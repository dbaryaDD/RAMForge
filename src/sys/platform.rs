//! Concrete clock, config persistence, and report disk adapters.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::engine::{Clock, ConfigStore, ReportStore};
use crate::core::model::RamError;
use crate::sys::win32::local_utc_offset_seconds;

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    }

    fn local_utc_offset_secs(&self) -> i64 {
        local_utc_offset_seconds()
    }
}

#[derive(Debug, Clone)]
pub struct JsonFileConfigStore {
    path: PathBuf,
}

impl JsonFileConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl ConfigStore for JsonFileConfigStore {
    fn load(&self) -> Result<Option<String>, RamError> {
        if !self.path.exists() {
            return Ok(None);
        }
        fs::read_to_string(&self.path)
            .map(Some)
            .map_err(|e| RamError::StorageFailed {
                op: "read config",
                detail: format!("{}: {e}", self.path.display()),
            })
    }

    fn save(&self, json: &str) -> Result<(), RamError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| RamError::StorageFailed {
                op: "create config dir",
                detail: e.to_string(),
            })?;
        }
        fs::write(&self.path, json).map_err(|e| RamError::StorageFailed {
            op: "write config",
            detail: format!("{}: {e}", self.path.display()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct DiskReportStore {
    dir: PathBuf,
}

impl DiskReportStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
}

impl ReportStore for DiskReportStore {
    fn save_report(&self, filename: &str, json: &str) -> Result<String, RamError> {
        fs::create_dir_all(&self.dir).map_err(|e| RamError::StorageFailed {
            op: "create reports dir",
            detail: e.to_string(),
        })?;
        let full = self.dir.join(filename);
        fs::write(&full, json).map_err(|e| RamError::StorageFailed {
            op: "write report",
            detail: format!("{}: {e}", full.display()),
        })?;
        Ok(full.to_string_lossy().into_owned())
    }
}
