use leptos::prelude::*;
use leptos_router::components::A;

use crate::app::components::{job_kind_label, job_stage_label, job_status_label};
use crate::app::{list_jobs, CancelJob, DeleteJob, QueueEntry};

fn format_ts(ts: Option<i64>) -> String {
    match ts {
        Some(ts) => chrono::DateTime::from_timestamp(ts, 0)
            .unwrap_or_default()
            .with_timezone(&chrono::FixedOffset::east_opt(8 * 3600).unwrap())
            .format("%Y-%m-%d %H:%M")
            .to_string(),
        None => "-".to_string(),
    }
}

fn status_badge_class(status: &str) -> &'static str {
    match status {
        "done" => "job-badge job-done",
        "failed" => "job-badge job-failed",
        "running" => "job-badge job-running",
        _ => "job-badge job-queued",
    }
}

#[component]
pub fn Queue() -> impl IntoView {
    let trigger = RwSignal::new(0u32);
    let jobs = Resource::new(move || trigger.get(), |_| list_jobs());
    let cancel_action = ServerAction::<CancelJob>::new();
    let delete_action = ServerAction::<DeleteJob>::new();
    Effect::new(move |_| {
        if cancel_action.version().get() > 0 || delete_action.version().get() > 0 {
            trigger.update(|n| *n += 1);
        }
    });

    let has_active = move || {
        jobs.get()
            .and_then(|r| r.ok())
            .map(|js| js.iter().any(|j| j.status == "queued" || j.status == "running"))
            .unwrap_or(false)
    };

    // Re-poll every 3s while any job is queued or running.
    Effect::new(move |_| {
        if has_active() {
            #[cfg(target_arch = "wasm32")]
            {
                use wasm_bindgen::closure::Closure;
                use wasm_bindgen::JsCast;
                let cb: Closure<dyn FnMut()> = Closure::once(move || {
                    trigger.update(|n| *n += 1);
                });
                let _ = web_sys::window()
                    .expect("window")
                    .set_timeout_with_callback_and_timeout_and_arguments_0(
                        cb.as_ref().unchecked_ref(),
                        3_000,
                    );
                cb.forget();
            }
        }
    });

    view! {
        <div class="page">
            <div class="page-header">
                <h1>"任务队列"</h1>
                <button
                    class="btn btn-sm btn-secondary"
                    on:click=move |_| trigger.update(|n| *n += 1)
                >
                    "续签"
                </button>
            </div>

            <Suspense fallback=|| view! { <p class="loading">"任务加载中…"</p> }>
                {move || {
                    jobs.get()
                        .map(|result| match result {
                            Err(e) => {
                                view! {
                                    <p class="error">"队列加载失败：" {e.to_string()}</p>
                                }
                                    .into_any()
                            }
                            Ok(entries) if entries.is_empty() => {
                                view! { <p class="muted">"暂无任务。"</p> }.into_any()
                            }
                            Ok(entries) => {
                                view! {
                                    <table class="table">
                                        <thead>
                                            <tr>
                                                <th>"应用"</th>
                                                <th>"设备"</th>
                                                <th>"类型"</th>
                                                <th>"状态"</th>
                                                <th>"开始时间"</th>
                                                <th>"完成时间"</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {entries
                                                .into_iter()
                                                .map(|j: QueueEntry| {
                                                    let device_href = format!(
                                                        "/devices/{}",
                                                        j.device_id,
                                                    );
                                                    let is_running = j.status == "running";
                                                    let badge_class = status_badge_class(
                                                        &j.status,
                                                    );
                                                    let progress = j.progress;
                                                    let stage = j.stage.clone();
                                                    let error = j.error.clone();
                                                    let attempts = j.attempts;
                                                    let job_id = j.id.clone();
                                                    let is_active = j.status == "queued"
                                                        || j.status == "running";
                                                    view! {
                                                        <tr>
                                                            <td>{j.app_name}</td>
                                                            <td>
                                                                <A
                                                                    href=device_href
                                                                    attr:class="nav-link"
                                                                >
                                                                    {j.device_name}
                                                                </A>
                                                            </td>
                                                            <td>{job_kind_label(&j.kind)}</td>
                                                            <td>
                                                                <span class=badge_class>
                                                                    {job_status_label(&j.status)}
                                                                </span>
                                                                {is_running
                                                                    .then(|| {
                                                                        stage
                                                                            .map(|s| {
                                                                                view! {
                                                                                    <span class="job-stage">
                                                                                        " - " {job_stage_label(&s)}
                                                                                    </span>
                                                                                }
                                                                            })
                                                                    })}
                                                                {is_running
                                                                    .then(|| {
                                                                        view! {
                                                                            <div class="job-progress-bar-wrap">
                                                                                <progress
                                                                                    max="100"
                                                                                    value=progress
                                                                                    class="job-progress-bar"
                                                                                ></progress>
                                                                                <span class="job-progress-pct">
                                                                                    {progress} "%"
                                                                                </span>
                                                                            </div>
                                                                        }
                                                                    })}
                                                                {(attempts > 1).then(|| view! {
                                                                    <div class="muted">{format!("已尝试 {attempts} 次")}</div>
                                                                })}
                                                                {error
                                                                    .map(|e| {
                                                                        view! {
                                                                            <div class="error">{e}</div>
                                                                        }
                                                                    })}
                                                            </td>
                                                            <td>{format_ts(j.started_at)}</td>
                                                            <td>{format_ts(j.finished_at)}</td>
                                                            <td>
                                                                {if is_active {
                                                                    let id = job_id.clone();
                                                                    view! {
                                                                        <button
                                                                            class="btn btn-sm btn-secondary"
                                                                            on:click=move |_| {
                                                                                cancel_action.dispatch(CancelJob {
                                                                                    job_id: id.clone(),
                                                                                });
                                                                            }
                                                                        >
                                                                            "取消"
                                                                        </button>
                                                                    }
                                                                    .into_any()
                                                                } else {
                                                                    let id = job_id.clone();
                                                                    view! {
                                                                        <button
                                                                            class="btn btn-sm btn-secondary"
                                                                            on:click=move |_| {
                                                                                delete_action.dispatch(DeleteJob {
                                                                                    job_id: id.clone(),
                                                                                });
                                                                            }
                                                                        >
                                                                            "删除"
                                                                        </button>
                                                                    }
                                                                    .into_any()
                                                                }}
                                                            </td>
                                                        </tr>
                                                    }
                                                })
                                                .collect_view()}
                                        </tbody>
                                    </table>
                                }
                                    .into_any()
                            }
                        })
                }}
            </Suspense>
        </div>
    }
}
