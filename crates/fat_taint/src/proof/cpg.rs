//! Joern c2cpg invocation — build CPG from normalized source tree and run queries.

use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;
use tracing::info;

#[derive(Debug, Error)]
pub enum CpgError {
    #[error("Joern c2cpg not found in PATH")]
    C2cpgNotFound,
    #[error("Joern not found in PATH")]
    JoernNotFound,
    #[error("c2cpg failed: {0}")]
    C2cpgFailed(String),
    #[error("Joern query failed: {0}")]
    QueryFailed(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// Build a CPG from a directory of C source files.
///
/// c2cpg writes into a fresh staging directory next to the destination; the
/// finished artifact is verified and then renamed over `output_cpg` so a
/// failed or no-op producer never reuses an older file or replaces a previous
/// artifact with partial output.
pub fn build_cpg(source_dir: &Path, output_cpg: &Path) -> Result<(), CpgError> {
    info!(source = %source_dir.display(), cpg = %output_cpg.display(), "Building CPG");

    let staging = staging_dir(output_cpg)?;
    let staged_cpg = staging.path().join("output.cpg.bin");
    build_cpg_into(source_dir, &staged_cpg)?;
    std::fs::rename(&staged_cpg, output_cpg)?;
    info!(cpg = %output_cpg.display(), "CPG built successfully");
    Ok(())
}

fn staging_dir(output_cpg: &Path) -> Result<tempfile::TempDir, CpgError> {
    let parent = output_cpg
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    Ok(tempfile::Builder::new()
        .prefix("fat-cpg-stage-")
        .tempdir_in(parent)?)
}

fn build_cpg_into(source_dir: &Path, staged_cpg: &Path) -> Result<(), CpgError> {
    check_c2cpg()?;
    let c2cpg = find_c2cpg()?;

    let output = Command::new(&c2cpg)
        .arg(source_dir)
        .arg("--output")
        .arg(staged_cpg)
        .output()
        .map_err(|e| CpgError::C2cpgFailed(e.to_string()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CpgError::C2cpgFailed(stderr.into_owned()));
    }

    let metadata = std::fs::metadata(staged_cpg).map_err(|_| {
        CpgError::C2cpgFailed(
            "c2cpg reported success but produced no CPG artifact in the staging directory"
                .to_string(),
        )
    })?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(CpgError::C2cpgFailed(
            "c2cpg produced an empty CPG artifact".to_string(),
        ));
    }
    Ok(())
}

/// Run a Joern query script against a CPG and return stdout.
pub fn run_query(cpg_path: &Path, query_script: &Path) -> Result<String, CpgError> {
    check_joern()?;

    info!(cpg = %cpg_path.display(), query = %query_script.display(), "Running query");

    // Joern creates its scratch `workspace/` directory in the current working
    // directory. Keep that scratch directory separate from the retained CPG
    // and pass absolute paths so relative inputs still resolve after the
    // directory change.
    let cpg_abs = std::fs::canonicalize(cpg_path)?;
    let script_abs = std::fs::canonicalize(query_script)?;
    let scratch = tempfile::Builder::new().prefix("fat-joern-").tempdir()?;
    let output = Command::new("joern")
        .current_dir(scratch.path())
        .arg("--script")
        .arg(&script_abs)
        .arg(&cpg_abs)
        .output()
        .map_err(|e| CpgError::QueryFailed(e.to_string()))?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !output.status.success() {
        return Err(CpgError::QueryFailed(format!(
            "stdout: {stdout}\nstderr: {stderr}"
        )));
    }

    Ok(stdout)
}

/// Run an inline Joern query string against a CPG.
pub fn run_inline_query(cpg_path: &Path, query: &str) -> Result<String, CpgError> {
    let tmp = tempfile::NamedTempFile::new()?;
    std::fs::write(tmp.path(), format!("{query}\n"))?;

    // `run_query` loads the CPG positionally; prepending `importCpg` here
    // would try to open the temporary script as a CPG.
    run_query(cpg_path, tmp.path())
}

/// Build a CPG from a normalized C source tree and run the command-injection
/// query (specified sources/sinks plus operator-supplied source names).
pub fn analyze_command_injection(
    source_dir: &Path,
    output_cpg: &Path,
    primary_sources: &[String],
    secondary_sources: &[String],
) -> Result<String, CpgError> {
    let staging = staging_dir(output_cpg)?;
    let staged_cpg = staging.path().join("result.cpg.bin");
    build_cpg_into(source_dir, &staged_cpg)?;

    let query = crate::proof::queries::command_injection::combined_query(
        primary_sources,
        secondary_sources,
    );
    let tmp = tempfile::NamedTempFile::new()?;
    std::fs::write(tmp.path(), query)?;
    let report = run_query(&staged_cpg, tmp.path())?;

    // Publish only after both the producer and the query succeed, so an
    // existing output is preserved on any failure in this invocation.
    std::fs::rename(&staged_cpg, output_cpg)?;
    Ok(report)
}

/// Load a semantics file into a Joern session.
pub fn load_semantics(semantics_path: &Path) -> String {
    format!(
        "importCpg.semantics.fromFile(\"{}\")\n",
        semantics_path.display()
    )
}

fn find_c2cpg() -> Result<PathBuf, CpgError> {
    // Check PATH
    if let Ok(output) = Command::new("which").arg("c2cpg").output() {
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return Ok(PathBuf::from(path));
        }
    }

    // Check Joern installation directory
    let joern_dirs = ["/opt/homebrew/Cellar/joern", "/usr/local/share/joern"];
    for dir in &joern_dirs {
        let pattern = format!("{dir}/*/libexec/frontends/c2cpg/bin/c2cpg");
        if let Ok(mut entries) = glob::glob(&pattern) {
            if let Some(entry) = entries.by_ref().flatten().next() {
                return Ok(entry.to_path_buf());
            }
        }
        // Try without glob
        let path = PathBuf::from(dir);
        if path.exists() {
            for e in walkdir::WalkDir::new(&path)
                .max_depth(5)
                .into_iter()
                .flatten()
            {
                if e.file_name() == "c2cpg" && e.file_type().is_file() {
                    return Ok(e.path().to_path_buf());
                }
            }
        }
    }

    Err(CpgError::C2cpgNotFound)
}

fn check_c2cpg() -> Result<(), CpgError> {
    find_c2cpg().map(|_| ())
}

fn check_joern() -> Result<(), CpgError> {
    Command::new("joern")
        .arg("--help")
        .output()
        .map_err(|_| CpgError::JoernNotFound)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Integration check against a local Joern. Skipped on hosts without Joern
    /// so the workspace test suite stays hermetic.
    #[test]
    fn cleaned_decompiled_c_builds_a_cpg_with_named_calls() {
        if find_c2cpg().is_err() || check_joern().is_err() {
            return;
        }
        // c2cpg skips dot-prefixed directories; use a visible temp directory.
        let dir = tempfile::Builder::new()
            .prefix("fat-cpg-")
            .tempdir()
            .unwrap();
        let raw = concat!(
            "int sym.vuln(int32_t arg1)\n",
            "{\n",
            "    char *pcVar1;\n",
            "    pcVar1 = (*_reloc.getenv)(arg1);\n",
            "    (*_reloc.system)(pcVar1);\n",
            "    return 0;\n",
            "}\n",
        );
        std::fs::write(
            dir.path().join("sample.c"),
            crate::normalizer::clean::clean_source(raw),
        )
        .unwrap();
        let cpg = dir.path().join("sample.cpg.bin");
        build_cpg(dir.path(), &cpg).unwrap();
        let output = run_inline_query(
            &cpg,
            "println(\"system_calls=\" + cpg.call.name(\"system\").l.size); \
             println(\"getenv_calls=\" + cpg.call.name(\"getenv\").l.size)",
        )
        .unwrap();
        assert!(output.contains("system_calls=1"), "{output}");
        assert!(output.contains("getenv_calls=1"), "{output}");

        let report =
            analyze_command_injection(dir.path(), &dir.path().join("q.cpg.bin"), &[], &[]).unwrap();
        assert!(report.contains("Command Injection Analysis"), "{report}");
    }
}
