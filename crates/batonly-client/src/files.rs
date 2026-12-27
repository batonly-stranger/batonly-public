//! Files A attaches to a task.

use std::fs;
use std::path::Path;

use crate::model::Attachment;

/// Name and size of each file A picked. Only regular files are accepted:
/// symlinks and folders are refused, so a picked link can't smuggle in a
/// different file.
///
/// # Errors
///
/// A message naming the first path that is missing or not a regular file.
pub fn describe(paths: &[String]) -> Result<Vec<Attachment>, String> {
    paths
        .iter()
        .map(|p| {
            let path = Path::new(p);
            let meta = fs::symlink_metadata(path).map_err(|e| format!("{p}: {e}"))?;
            if !meta.file_type().is_file() {
                return Err(format!("{p} is not a regular file"));
            }
            let name = path
                .file_name()
                .map_or_else(|| p.clone(), |n| n.to_string_lossy().into_owned());
            Ok(Attachment {
                path: p.clone(),
                name,
                size: meta.len(),
                sha256: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_files_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("report.pdf");
        fs::write(&file, b"12345").unwrap();
        let ok = describe(&[file.display().to_string()]).unwrap();
        assert_eq!((ok[0].name.as_str(), ok[0].size), ("report.pdf", 5));

        assert!(
            describe(&[dir.path().display().to_string()])
                .unwrap_err()
                .contains("not a regular file")
        );
        assert!(describe(&[dir.path().join("missing").display().to_string()]).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link.pdf");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(
                describe(&[link.display().to_string()])
                    .unwrap_err()
                    .contains("not a regular file")
            );
        }
    }
}
