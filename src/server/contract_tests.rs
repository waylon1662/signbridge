//! 跨端契约校验（U5）：tests/fixtures/server-contract.json
//! 与 sidebridge 仓 Fixtures/server-contract.json 必须完全
//! 一致（两边各存一份，改契约同步改）。本测试把 fixture
//! 与服务端真源对齐：协议版本、服务端最坏同步段预算、
//! 客户端超时覆盖、错误码全集、serverTime 端点、429
//! 形状。服务端改了任一项而没同步 fixture，这里先红；
//! 客户端（iOS/Helper）另有同 fixture 校验。

use serde_json::Value;
use std::collections::BTreeSet;

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/server-contract.json"))
        .expect("server-contract fixture json")
}

fn u64_at(v: &Value, path: &[&str]) -> u64 {
    let mut cur = v;
    for key in path {
        cur = &cur[key];
    }
    cur.as_u64().unwrap_or_else(|| panic!("fixture 缺数值 {path:?}"))
}

/// 从源码里提取服务端实际下发的错误码：api_error/fail
/// 调用、{"code": "x"}、门禁元组与常量码。提取不到的
/// 动态码（portal_external_timeout 常量、job_input_missing
/// 等）靠下面全集比对暴露，新增下发方式须同步提取规则。
fn extract_error_codes(src: &str, include_gate_tuples: bool,
                       out: &mut BTreeSet<String>) {
    // 取 marker 后紧跟的第一个引号 token（允许中间隔
    // StatusCode::X, 与空白/换行）；token 须小写蛇形。
    let quoted_after = |text: &str| -> Option<String> {
        let text = text.trim_start();
        let text = if let Some(rest) = text.strip_prefix("StatusCode::") {
            let comma = rest.find(',')?;
            rest[comma + 1..].trim_start()
        } else { text };
        let inner = text.strip_prefix('"')?;
        let end = inner.find('"')?;
        let token = &inner[..end];
        let ok = !token.is_empty() && token.len() <= 64
            && token.bytes().all(|b| b.is_ascii_lowercase()
                || b.is_ascii_digit() || b == b'_');
        ok.then(|| token.to_string())
    };
    let scan = |marker: &str, out: &mut BTreeSet<String>| {
        let mut rest = src;
        while let Some(pos) = rest.find(marker) {
            let after = &rest[pos + marker.len()..];
            if let Some(code) = quoted_after(after) {
                out.insert(code);
            }
            rest = after;
        }
    };
    scan("api_error(", out);
    scan("fail(", out);
    scan("\"code\":", out);
    if include_gate_tuples {
        // ops.rs 版本门禁元组 Some(("code", 文案))；其它
        // 文件的 Some(( 是上传分类等非错误码，不扫。
        scan("Some((", out);
    }
    // (StatusCode::X, "code") 映射元组（portal 错误分类）；
    // 须带下划线，排除 (StatusCode, "sign") 类分类元组。
    let mut rest = src;
    while let Some(pos) = rest.find("(StatusCode::") {
        let after = &rest[pos + 1..];
        if let Some(code) = quoted_after(after) {
            if code.contains('_') {
                out.insert(code);
            }
        }
        rest = after;
    }
}

#[test]
fn contract_fixture_matches_server() {
    let f = fixture();
    // 协议版本单一真源。
    assert_eq!(u64_at(&f, &["version", "apiVersion"]),
        crate::server::ops::API_VERSION as u64);
    assert_eq!(u64_at(&f, &["version", "minClientApiVersion"]),
        crate::server::ops::MIN_CLIENT_API_VERSION as u64);
    // 服务端最坏同步段与真源常量对齐。
    let worst = |k: &str| u64_at(&f, &["serverWorstSyncSecs", k]);
    assert_eq!(worst("portalQueueWait"),
        crate::server::auth::PORTAL_QUEUE_WAIT.as_secs());
    assert_eq!(worst("portalSegment"),
        crate::server::auth::PORTAL_EXTERNAL_TIMEOUT.as_secs());
    assert_eq!(worst("portalLongSegment"),
        crate::server::auth::PORTAL_EXTERNAL_TIMEOUT_LONG.as_secs());
    // 客户端预算覆盖最坏同步段（与 iOS/Helper 单测同口径）。
    let budget = |k: &str| u64_at(&f, &["timeoutBudgetsSecs", k]);
    assert!(budget("refreshProfiles") > worst("portalQueueWait")
        + worst("refreshTotal") + worst("refreshRollback"));
    assert!(budget("signSubmit") > worst("signUploadTotal")
        + worst("portalQueueWait") + worst("devSession")
        + 2 * worst("portalSegment"));
    assert!(budget("resignSubmit")
        > worst("resignCopy") + worst("resignCacheKey"));
    assert!(budget("helperRegisterTeam") > worst("portalQueueWait")
        + worst("portalLongSegment") + 2 * worst("portalSegment"));
    for key in ["helperCertStatus", "helperSignSubmit"] {
        assert!(budget(key) > worst("certQueryFlight")
            + worst("portalQueueWait") + worst("portalLongSegment")
            + 2 * worst("portalSegment"), "{key}");
    }
    assert!(budget("resource") >= budget("signSubmit"));
    // sign 下载：fixture 最坏值与服务端真源常量对齐，
    // iOS signDownload 覆盖服务端流总上限（旧 1500 <
    // 1800 未覆盖），resource 覆盖最长单请求。
    assert_eq!(worst("signDownloadTotal"),
        crate::server::api::DOWNLOAD_TOTAL_TIMEOUT.as_secs());
    assert_eq!(worst("signDownloadIdle"),
        crate::server::api::DOWNLOAD_IDLE_TIMEOUT.as_secs());
    assert!(budget("signDownload") > worst("signDownloadTotal"));
    assert!(budget("resource") >= budget("signDownload"));
    // refresh 上限与服务端校验同口径（api.rs refresh_profiles_inner）。
    assert_eq!(u64_at(&f, &["refreshCaps", "itemsMax"]), 20);
    assert_eq!(u64_at(&f, &["refreshCaps", "nameMaxChars"]), 64);
    assert_eq!(u64_at(&f, &["refreshCaps", "appGroupsMax"]), 20);
    assert_eq!(u64_at(&f, &["refreshCaps", "entitlementKeysMax"]), 50);
    // 429 形状：保留码 + Retry-After 头/body 双下发。
    assert_eq!(u64_at(&f, &["rateLimit", "status"]), 429);
    assert_eq!(f["rateLimit"]["preserveErrorCode"], Value::Bool(true));
    assert_eq!(f["errorShape"]["error"]["code"], "rate_limited");
    assert!(f["errorShape"]["error"]["retryAfterSecs"].is_number());
    // serverTime 端点清单：Helper 三处 + iOS /status + 向导建会话。
    let endpoints: Vec<&str> = f["serverTimeEndpoints"].as_array()
        .expect("serverTimeEndpoints")
        .iter().filter_map(|v| v.as_str()).collect();
    for ep in ["POST /helper/api/login", "GET /helper/api/status",
               "POST /helper/api/onboard/sessions", "GET /status",
               "POST /onboard/api/sessions"] {
        assert!(endpoints.contains(&ep), "fixture 缺 serverTime 端点 {ep}");
    }
    // 源码里 serverTime 实际下发处数不少于清单（helper 3 +
    // api status 2 分支 + onboard 建会话 1 = 6）。
    let helper_src = include_str!("helper.rs");
    let api_src = include_str!("api.rs");
    let onboard_src = include_str!("onboard.rs");
    let server_time_count = [helper_src, api_src, onboard_src].iter()
        .map(|s| s.matches("\"serverTime\": auth::now()").count())
        .sum::<usize>();
    assert!(server_time_count >= 6,
        "serverTime 下发处数 {server_time_count} < 6");
    assert!(f["statusSample"]["serverTime"].is_number());
    assert!(f["helperLoginSample"]["serverTime"].is_number());
    assert!(f["onboardSessionSample"]["serverTime"].is_number());

    // 错误码全集：源码提取 == fixture errorCodes（legacy
    // 是子集口径的旧码清单，不参与全集比对）。
    let mut extracted = BTreeSet::new();
    for (src, gate) in [(helper_src, false),
                        (include_str!("helper_admin.rs"), false),
                        (api_src, false),
                        (onboard_src, false),
                        (include_str!("auth.rs"), false),
                        (include_str!("ops.rs"), true),
                        (include_str!("backup_export.rs"), false),
                        (include_str!("admin.rs"), false)] {
        extract_error_codes(src, gate, &mut extracted);
    }
    // 常量下发、提取规则覆盖不到的码显式登记：
    // portal_external_timeout 走 PORTAL_EXTERNAL_TIMEOUT_CODE。
    extracted.insert(
        crate::server::auth::PORTAL_EXTERNAL_TIMEOUT_CODE.to_string());
    let fixture_codes: BTreeSet<String> = f["errorCodes"].as_array()
        .expect("errorCodes")
        .iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
    assert_eq!(extracted, fixture_codes,
        "服务端错误码与 fixture 不一致：源码独有 {:?}，fixture 独有 {:?}",
        extracted.difference(&fixture_codes).collect::<Vec<_>>(),
        fixture_codes.difference(&extracted).collect::<Vec<_>>());
    for code in f["legacyErrorCodes"].as_array().expect("legacy") {
        let code = code.as_str().expect("legacy code");
        assert!(fixture_codes.contains(code)
            || code == "portal_external_timeout",
            "legacy 码 {code} 不在现行码表");
    }
}
