use leptos::prelude::*;

use crate::app::{get_server_config, set_anisette_url};

// Baked in by build.rs from GitHub Actions environment variables.
// All are None when built locally.
const COMMIT_SHA: Option<&str> = option_env!("GIT_COMMIT_SHA");
const CI_RUN_NUMBER: Option<&str> = option_env!("CI_RUN_NUMBER");
const GIT_REF: Option<&str> = option_env!("GIT_REF_NAME");

#[component]
pub fn Settings() -> impl IntoView {
    let config = Resource::new(|| (), |_| get_server_config());

    let anisette_input = RwSignal::new(String::new());
    let anisette_saving = RwSignal::new(false);
    let anisette_msg = RwSignal::<Option<Result<(), String>>>::new(None);

    Effect::new(move |_| {
        if let Some(Ok(ref cfg)) = config.get() {
            anisette_input.set(cfg.anisette_url.clone());
        }
    });

    let on_anisette_save = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        let url = anisette_input.get();
        anisette_saving.set(true);
        anisette_msg.set(None);
        leptos::task::spawn_local(async move {
            let result = set_anisette_url(url).await.map_err(|e| e.to_string());
            anisette_msg.set(Some(result));
            anisette_saving.set(false);
        });
    };

    view! {
        <div class="page">
            <div class="page-header">
                <h1>"设置"</h1>
            </div>

            {COMMIT_SHA.map(|sha| {
                view! {
                    <div class="card">
                        <h2>"构建"</h2>
                        <table class="info-table">
                            <tbody>
                                <tr>
                                    <th>"提交"</th>
                                    <td class="mono">{sha}</td>
                                </tr>
                                {GIT_REF.map(|r| view! {
                                    <tr>
                                        <th>"分支/标签"</th>
                                        <td class="mono">{r}</td>
                                    </tr>
                                })}
                                {CI_RUN_NUMBER.map(|n| view! {
                                    <tr>
                                        <th>"CI 构建"</th>
                                        <td class="mono">{"#"}{n}</td>
                                    </tr>
                                })}
                            </tbody>
                        </table>
                    </div>
                }
            })}

            <Suspense fallback=|| view! { <p class="loading">"加载中…"</p> }>
                {move || {
                    config
                        .get()
                        .map(|r| match r {
                            Err(e) => {
                                view! {
                                    <p class="error">"配置加载失败：" {e.to_string()}</p>
                                }
                                    .into_any()
                            }
                            Ok(cfg) => {
                                view! {
                                    <div class="card">
                                        <h2>"服务器"</h2>
                                        <table class="info-table">
                                            <tbody>
                                                <tr>
                                                    <th>"监听地址"</th>
                                                    <td class="mono">{cfg.bind}</td>
                                                </tr>
                                                <tr>
                                                    <th>"日志级别"</th>
                                                    <td>{cfg.log_level}</td>
                                                </tr>
                                            </tbody>
                                        </table>
                                    </div>
                                    <div class="card">
                                        <h2>"存储"</h2>
                                        <table class="info-table">
                                            <tbody>
                                                <tr>
                                                    <th>"数据库"</th>
                                                    <td class="mono">{cfg.database_path}</td>
                                                </tr>
                                                <tr>
                                                    <th>"IPA 目录"</th>
                                                    <td class="mono">{cfg.ipa_dir}</td>
                                                </tr>
                                            </tbody>
                                        </table>
                                    </div>
                                    <div class="card">
                                        <h2>"续签调度"</h2>
                                        <table class="info-table">
                                            <tbody>
                                                <tr>
                                                    <th>"检查间隔"</th>
                                                    <td>
                                                        {format!("每 {} 小时", cfg.interval_hours)}
                                                    </td>
                                                </tr>
                                                <tr>
                                                    <th>"续签窗口"</th>
                                                    <td>
                                                        {format!(
                                                            "到期前 {} 天",
                                                            cfg.refresh_window_days,
                                                        )}
                                                    </td>
                                                </tr>
                                                <tr>
                                                    <th>"工作线程"</th>
                                                    <td>{cfg.worker_threads}</td>
                                                </tr>
                                            </tbody>
                                        </table>
                                    </div>
                                    <div class="card">
                                        <h2>"mDNS 发现"</h2>
                                        <table class="info-table">
                                            <tbody>
                                                <tr>
                                                    <th>"已启用"</th>
                                                    <td>
                                                        {if cfg.mdns_enabled { "是" } else { "否" }}
                                                    </td>
                                                </tr>
                                                {(!cfg.mdns_interface.is_empty())
                                                    .then(|| {
                                                        view! {
                                                            <tr>
                                                                <th>"网卡"</th>
                                                                <td class="mono">{cfg.mdns_interface}</td>
                                                            </tr>
                                                        }
                                                    })}
                                            </tbody>
                                        </table>
                                    </div>
                                    <p class="hint">
                                        "修改设置请编辑 " <code>"jas.toml"</code>
                                        "（或用 " <code>"JAS_CONFIG"</code>
                                        " 指定自定义路径），然后重启 JAS。"
                                    </p>
                                    <div class="card">
                                        <h2>"备份"</h2>
                                        <p class="hint">
                                            "导出/导入服务端备份（登录态、配对、设备映射；令牌不导出）。需要管理员密码。"
                                        </p>
                                        <a class="btn btn-primary" href="/admin/backup">
                                            "打开备份页"
                                        </a>
                                    </div>
                                    <div class="card">
                                        <h2>"Anisette 服务器"</h2>
                                        <form on:submit=on_anisette_save>
                                            <div class="form-row">
                                                <label class="form-field">
                                                    "服务器地址"
                                                    <input
                                                        type="url"
                                                        required
                                                        placeholder="https://ani.stikstore.app"
                                                        prop:value=anisette_input
                                                        on:input=move |e| {
                                                            anisette_input.set(event_target_value(&e))
                                                        }
                                                    />
                                                </label>
                                            </div>
                                            <button
                                                type="submit"
                                                class="btn btn-primary"
                                                prop:disabled=anisette_saving
                                            >
                                                {move || {
                                                    if anisette_saving.get() { "保存中…" } else { "保存" }
                                                }}
                                            </button>
                                        </form>
                                        {move || {
                                            anisette_msg.get().map(|r| match r {
                                                Ok(()) => view! {
                                                    <p class="success form-msg">"已保存。"</p>
                                                }
                                                    .into_any(),
                                                Err(e) => view! {
                                                    <p class="error form-msg">{e}</p>
                                                }
                                                    .into_any(),
                                            })
                                        }}
                                    </div>
                                }
                                    .into_any()
                            }
                        })
                }}
            </Suspense>
        </div>
    }
}
