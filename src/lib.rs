//! Velatus: A Python module for masking sensitive information in log messages.

use std::collections::HashSet;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use log::debug;
use pyo3::{prelude::*, types::PyString};

/// A logging Formatter that masks secrets using Aho-Corasick matching.
#[pyclass]
struct SecretFormatter {
    /// Multi-pattern matcher built from the secret strings.
    matcher: AhoCorasick,
    /// The underlying Python logging formatter.
    formatter: Py<PyAny>,
    /// Replacement text for masked secrets.
    mask: String,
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
        let secrets = normalize_secrets(secrets)?;

        debug!("Creating secret formatter for {} secrets", secrets.len());

        let matcher = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(secrets.iter().map(String::as_str))
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e.to_string()))?;

        let formatter = if let Some(formatter) = existing_formatter {
            formatter
        } else {
            let logging = py.import("logging")?;
            logging.getattr("Formatter")?.call0()?.unbind()
        };

        Ok(SecretFormatter {
            matcher,
            formatter,
            mask: mask.unwrap_or_else(|| "[MASKED]".to_string()),
        })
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
        let mut matches = self.matcher.find_iter(text).peekable();

        if matches.peek().is_none() {
            // Preserve the plain str return type even for a str subclass.
            return if message.is_exact_instance_of::<PyString>() {
                Ok(message)
            } else {
                Ok(PyString::new(message.py(), text))
            };
        }

        let mut masked = String::with_capacity(text.len());
        let mut last_end = 0;

        for mat in matches {
            masked.push_str(&text[last_end..mat.start()]);
            masked.push_str(&self.mask);
            last_end = mat.end();
        }

        masked.push_str(&text[last_end..]);
        Ok(PyString::new(message.py(), &masked))
    }
}

/// Extract, validate, and deduplicate the list of secret strings.
fn normalize_secrets(secrets: Vec<Bound<PyString>>) -> PyResult<Vec<String>> {
    let mut secrets = secrets
        .into_iter()
        .map(|secret| secret.extract::<String>())
        .collect::<PyResult<Vec<_>>>()?;

    if secrets.is_empty() {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "At least one secret must be provided",
        ));
    }

    if secrets.iter().any(String::is_empty) {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "Secrets must not be empty strings",
        ));
    }

    let mut seen = HashSet::new();
    secrets.retain(|secret| seen.insert(secret.clone()));

    Ok(secrets)
}

/// Velatus: A Python module for masking sensitive information in log messages.
#[pymodule]
fn velatus(m: &Bound<'_, PyModule>) -> PyResult<()> {
    pyo3_log::init();
    m.add_class::<SecretFormatter>()?;
    Ok(())
}
