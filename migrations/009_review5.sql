-- Last counted install-link download, so Range resumes are only
-- uncounted shortly after a counted download (a Range starting at
-- byte 1 must not bypass the download limit forever).
ALTER TABLE onboard_sessions ADD COLUMN install_last_download_at INTEGER;
