// Shared UI components.

/// Formats a remaining duration (in seconds) as a single rounded-up unit:
/// days while >= 1 day, then hours while >= 1 hour, then minutes while >= 1
/// minute, then seconds. Always rounds up (e.g. 6.1 days -> "7d", 5.9 days ->
/// "6d") so the counter never understates how much time is left.
pub fn round_up_duration(remaining_secs: i64) -> String {
    if remaining_secs <= 0 {
        return "已过期".to_string();
    }
    if remaining_secs >= 86400 {
        let days = (remaining_secs as f64 / 86400.0).ceil() as i64;
        format!("{days}天")
    } else if remaining_secs >= 3600 {
        let hours = (remaining_secs as f64 / 3600.0).ceil() as i64;
        format!("{hours}小时")
    } else if remaining_secs >= 60 {
        let mins = (remaining_secs as f64 / 60.0).ceil() as i64;
        format!("{mins}分钟")
    } else {
        format!("{remaining_secs}秒")
    }
}

/// Chinese label for a job status stored in the DB (queued/running/done/failed).
pub fn job_status_label(status: &str) -> String {
    match status {
        "queued" => "排队中".to_string(),
        "running" => "运行中".to_string(),
        "done" => "已完成".to_string(),
        "failed" => "失败".to_string(),
        other => other.to_string(),
    }
}

/// Chinese label for a job kind stored in the DB (install/refresh).
pub fn job_kind_label(kind: &str) -> String {
    match kind {
        "install" => "安装".to_string(),
        "refresh" => "续签".to_string(),
        other => other.to_string(),
    }
}

/// Chinese label for a job progress stage (zipping/uploading/installing/refreshing).
pub fn job_stage_label(stage: &str) -> String {
    match stage {
        "zipping" => "打包中".to_string(),
        "uploading" => "上传中".to_string(),
        "installing" => "安装中".to_string(),
        "refreshing" => "续签中".to_string(),
        s if s.starts_with("refresh_retry_") => {
            // 旧版遗留 stage（新版续签不再自动重试）：
            // refresh_retry_<已失败次数>_of_<上限>
            let parts: Vec<&str> = s.split('_').collect();
            if parts.len() == 5 {
                format!("续签失败（旧版重试记录，第 {}/{} 次）", parts[2], parts[4])
            } else {
                "续签失败（旧版重试记录）".to_string()
            }
        }
        other => other.to_string(),
    }
}

/// Prompt for destrictive actions, calls the browser's alert and
/// returns what the user chooses.
pub fn confirm(message: &str) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .and_then(|w| w.confirm_with_message(message).ok())
            .unwrap_or(false)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = message;
        false
    }
}
