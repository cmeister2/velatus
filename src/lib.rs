//! Velatus: A Python module for masking sensitive information in log messages.

mod prefilter;

use std::{collections::HashSet, sync::Arc};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, Input, Match, MatchKind};
use log::debug;
use pyo3::{prelude::*, types::PyString};

use prefilter::ShiftTable;

/// Compiled secrets and mask shared by one group of handlers.
struct Redactor {
    /// Multi-pattern matcher built from the secret strings.
    matcher: AhoCorasick,
    /// Optional lookup tables for skipping impossible starting positions.
    shifts: Option<ShiftTable>,
    /// Replacement text for masked secrets.
    mask: String,
}

impl Redactor {
    /// Find the next match after skipping bytes that cannot start a secret.
    fn find(&self, text: &str, offset: usize) -> Option<Match> {
        let start = match &self.shifts {
            Some(table) => offset + table.candidate(&text.as_bytes()[offset..])?,
            None => offset,
        };
        // A candidate can fall inside a UTF-8 character. Only the actual
        // match boundaries returned by the matcher are safe for slicing str.
        self.matcher.find(Input::new(text).span(start..text.len()))
    }
}

/// A logging formatter that masks secrets after formatting the record.
#[pyclass]
struct SecretFormatter {
    /// Shared rules for masking the final message.
    redactor: Arc<Redactor>,
    /// The underlying Python logging formatter.
    formatter: Py<PyAny>,
}

impl SecretFormatter {
    /// Wrap a handler's formatter, or create its default formatter.
    ///
    /// # Errors
    /// Propagates errors from Python when creating a default formatter.
    fn wrap(
        py: Python<'_>,
        redactor: Arc<Redactor>,
        existing_formatter: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        let formatter = match existing_formatter {
            Some(formatter) => formatter,
            None => py
                .import("logging")?
                .getattr("Formatter")?
                .call0()?
                .unbind(),
        };
        Ok(Self {
            redactor,
            formatter,
        })
    }
}

#[pymethods]
impl SecretFormatter {
    /// Create a new `SecretFormatter` instance.
    #[new]
    #[pyo3(signature = (secrets, mask=None, existing_formatter=None))]
    fn new(
        py: Python<'_>,
        secrets: Vec<Bound<PyString>>,
        mask: Option<String>,
        existing_formatter: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        let patterns = normalize_secrets(&secrets)?;

        debug!("Creating secret formatter for {} secrets", patterns.len());

        let matcher = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&patterns)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e.to_string()))?;

        let shifts = ShiftTable::build(&patterns, matcher.min_pattern_len());
        drop(secrets);
        let redactor = Arc::new(Redactor {
            matcher,
            shifts,
            mask: mask.unwrap_or_else(|| "[MASKED]".to_string()),
        });
        Self::wrap(py, redactor, existing_formatter)
    }

    /// Wrap another handler without recompiling the secrets.
    #[pyo3(name = "_with_formatter")]
    fn with_formatter(
        &self,
        py: Python<'_>,
        existing_formatter: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        Self::wrap(py, Arc::clone(&self.redactor), existing_formatter)
    }

    /// Format the log record and mask secrets in the resulting message.
    fn format<'py>(
        &self,
        py: Python<'py>,
        record: Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyString>> {
        let result = self
            .formatter
            .bind(py)
            .call_method1(pyo3::intern!(py, "format"), (record,))?;
        let message = match result.cast_into::<PyString>() {
            Ok(s) => s,
            Err(e) => e.into_inner().str()?,
        };
        self.redact(message)
    }

    /// Redact secrets from exceptions and write the traceback to stderr.
    fn handle_exception(
        &self,
        py: Python<'_>,
        exc_type: Bound<PyAny>,
        exc_value: Bound<PyAny>,
        exc_traceback: Option<Bound<PyAny>>,
    ) -> PyResult<()> {
        let traceback_module = py.import("traceback")?;
        let lines = traceback_module
            .call_method1("format_exception", (exc_type, exc_value, exc_traceback))?;
        let joined = PyString::new(py, "")
            .call_method1("join", (lines,))?
            .cast_into::<PyString>()?;
        let redacted = self.redact(joined)?;
        let sys_module = py.import("sys")?;
        let stderr = sys_module.getattr("stderr")?;
        stderr.call_method1("write", (redacted,))?;

        Ok(())
    }

    /// Replace secret occurrences with the literal mask.
    fn redact<'py>(&self, message: Bound<'py, PyString>) -> PyResult<Bound<'py, PyString>> {
        let text = message.to_str()?;
        let mut next = self.redactor.find(text, 0);

        if next.is_none() {
            // Preserve the plain str return type even for a str subclass.
            return if message.is_exact_instance_of::<PyString>() {
                Ok(message)
            } else {
                Ok(PyString::new(message.py(), text))
            };
        }

        let mut masked = String::with_capacity(text.len());
        let mut last_end = 0;

        while let Some(mat) = next {
            masked.push_str(&text[last_end..mat.start()]);
            masked.push_str(&self.redactor.mask);
            last_end = mat.end();
            next = self.redactor.find(text, last_end);
        }

        masked.push_str(&text[last_end..]);
        Ok(PyString::new(message.py(), &masked))
    }
}

/// Extract, validate, and deduplicate the list of secret strings.
fn normalize_secrets<'a>(secrets: &'a [Bound<'_, PyString>]) -> PyResult<Vec<&'a str>> {
    let mut secrets = secrets
        .iter()
        .map(PyStringMethods::to_str)
        .collect::<PyResult<Vec<_>>>()?;

    if secrets.is_empty() {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "At least one secret must be provided",
        ));
    }

    if secrets.iter().any(|secret| secret.is_empty()) {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "Secrets must not be empty strings",
        ));
    }

    let mut seen = HashSet::with_capacity(secrets.len());
    secrets.retain(|secret| seen.insert(*secret));

    Ok(secrets)
}

/// Velatus: A Python module for masking sensitive information in log messages.
#[pymodule]
fn velatus(m: &Bound<'_, PyModule>) -> PyResult<()> {
    pyo3_log::init();
    m.add_class::<SecretFormatter>()?;
    Ok(())
}
