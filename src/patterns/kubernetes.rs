use super::Token;
use regex::Regex;
use std::sync::LazyLock;

const DNS_LABEL: &str = "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?";

static NS_REGEXES: LazyLock<[(&str, Regex); 5]> = LazyLock::new(|| {
    [
        ("Namespace:", format!("({DNS_LABEL})")),
        ("namespace:", format!("({DNS_LABEL})")),
        ("pod ", format!("({DNS_LABEL})/")),
        (r#"pod=""#, format!("({DNS_LABEL})/")),
        ("pod=", format!(r"[^\s_]+_({DNS_LABEL})\(")),
    ]
    .map(|(marker, rest)| (marker, Regex::new(&format!("{marker}{rest}")).unwrap()))
});

static VOLUME_REGEXES: LazyLock<[Regex; 3]> = LazyLock::new(|| {
    [
        Regex::new(&format!(r#"volume "({DNS_LABEL}-secret)""#)).unwrap(),
        Regex::new(&format!(r#"volume "({DNS_LABEL}-token)""#)).unwrap(),
        Regex::new(r"volume (oidc-token)").unwrap(),
    ]
});

static PLUGIN_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"plugin type="([^"]+)""#).unwrap());

static POD_REGEXES: LazyLock<[(&str, Regex); 3]> = LazyLock::new(|| {
    [
        (r"\b", "Name:", format!(r"(?P<pod>{DNS_LABEL}-[a-z0-9]+)")),
        (
            "",
            "pod ",
            format!("({DNS_LABEL})/(?P<pod>(?:[a-z0-9-]|<[A-Z_]+>)+)"),
        ),
        ("", r#"pod=""#, format!(r#"({DNS_LABEL})/(?P<pod>[^"]+)""#)),
    ]
    .map(|(boundary, marker, rest)| {
        (
            marker,
            Regex::new(&format!("{boundary}{marker}{rest}")).unwrap(),
        )
    })
});

static GROUP_VERSION_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\b[a-z0-9]+(?:[.-][a-z0-9]+)*)?/v\d+(?:(?:alpha|beta)\d+)?\b").unwrap()
});

const UNQUOTED_VALUE_START: &str = "(?:[A-Za-z0-9]|<[A-Z_]+>)";
const UNQUOTED_VALUE_BODY: &str = r#"(?:[^\s,"'()\[\]{};:=]*[^\s,"'()\[\]{};:=.])?"#;

static NAME_FIELD_REGEXES: LazyLock<[(&str, Regex); 4]> = LazyLock::new(|| {
    let unquoted_value = format!("({UNQUOTED_VALUE_START}{UNQUOTED_VALUE_BODY})");
    let quoted = r#"([^"]+)""#;
    [
        (r#"ame: ""#, quoted),
        (r#"ame=""#, quoted),
        ("ame:", unquoted_value.as_str()),
        ("ame=", unquoted_value.as_str()),
    ]
    .map(|(marker, value)| {
        let separator = marker.strip_prefix("ame").unwrap();
        let pattern = format!("([a-zA-Z]*[Nn]ame){separator}{value}");
        (marker, Regex::new(&pattern).unwrap())
    })
});

pub struct KubernetesDetector;

impl KubernetesDetector {
    pub(crate) fn may_match(text: &str) -> bool {
        static MARKER: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"ame[:=]|amespace:|pod[ =]|volume |plugin type=|/v\d").unwrap()
        });
        MARKER.is_match(text)
    }

    pub fn detect_and_replace(text: &str) -> (String, Vec<Token>) {
        let mut tokens = Vec::new();
        let mut result = if Self::has_kubernetes_indicators(text) {
            let result = Self::normalize_group_versions(text, &mut tokens);

            let (result, pod_tokens) = Self::normalize_pod_names(result);
            tokens.extend(pod_tokens);

            let (mut result, ns_tokens) = Self::normalize_namespaces(result);
            tokens.extend(ns_tokens);

            if result.contains("volume ") {
                Self::normalize_volume_names(&mut result, &mut tokens);
            }
            if result.contains("plugin type=") {
                super::fold_matches(&mut result, &mut tokens, &PLUGIN_REGEX, |caps| {
                    Some((
                        Token::PluginType(caps[1].to_string()),
                        r#"plugin type="<PLUGIN>""#.to_string(),
                    ))
                });
            }
            result
        } else {
            text.to_string()
        };

        if result.contains("ame") {
            Self::normalize_name_fields(&mut result, &mut tokens);
        }

        (result, tokens)
    }

    fn has_kubernetes_indicators(text: &str) -> bool {
        ["kube", "namespace", "Namespace", "pod", "volume", "/v"]
            .iter()
            .any(|indicator| text.contains(indicator))
    }

    fn normalize_group_versions(text: &str, tokens: &mut Vec<Token>) -> String {
        let mut result = text.to_string();
        if text.contains("/v") {
            super::fold_matches(&mut result, tokens, &GROUP_VERSION_REGEX, |caps| {
                let m = caps.get(0).unwrap();
                let prev = m.start().checked_sub(1).map(|i| text.as_bytes()[i]);
                let continues = prev.is_some_and(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_')
                });
                (!continues).then(|| {
                    (
                        Token::Name(m.as_str().to_string()),
                        "<GROUP_VERSION>".to_string(),
                    )
                })
            });
        }
        result
    }

    fn normalize_namespaces(text: String) -> (String, Vec<Token>) {
        let mut result = text;
        let mut tokens = Vec::new();

        for &(marker, ref re) in NS_REGEXES.iter() {
            if !result.contains(marker) {
                continue;
            }
            super::fold_matches(&mut result, &mut tokens, re, |caps| {
                Some((
                    Token::KubernetesNamespace(caps[1].to_string()),
                    Self::replace_capture_by_position(caps, caps.get(1), "<NAMESPACE>"),
                ))
            });
        }

        (result, tokens)
    }

    fn replace_capture_by_position(
        caps: &regex::Captures,
        group: Option<regex::Match>,
        placeholder: &str,
    ) -> String {
        let whole = caps.get(0).unwrap();
        let group = group.unwrap();
        let text = whole.as_str();
        let (start, end) = (group.start() - whole.start(), group.end() - whole.start());
        format!("{}{placeholder}{}", &text[..start], &text[end..])
    }

    fn normalize_volume_names(result: &mut String, tokens: &mut Vec<Token>) {
        for re in VOLUME_REGEXES.iter() {
            super::fold_matches(result, tokens, re, |caps| {
                Some((
                    Token::VolumeName(caps[1].to_string()),
                    Self::replace_capture_by_position(caps, caps.get(1), "<VOLUME_NAME>"),
                ))
            });
        }
    }

    fn normalize_pod_names(text: String) -> (String, Vec<Token>) {
        let mut result = text;
        let mut tokens = Vec::new();

        for &(marker, ref re) in POD_REGEXES.iter() {
            if !result.contains(marker) {
                continue;
            }
            super::fold_matches(&mut result, &mut tokens, re, |caps| {
                Some((
                    Token::PodName(caps["pod"].to_string()),
                    Self::replace_capture_by_position(caps, caps.name("pod"), "<POD_NAME>"),
                ))
            });
        }

        (result, tokens)
    }

    fn normalize_name_fields(result: &mut String, tokens: &mut Vec<Token>) {
        for &(marker, ref re) in NAME_FIELD_REGEXES.iter() {
            if !result.contains(marker) {
                continue;
            }
            super::fold_matches(result, tokens, re, |caps| {
                let value = caps.get(2).unwrap();
                (Self::is_compound_name(value.as_str())
                    && Self::angle_brackets_are_placeholders(value.as_str()))
                .then(|| {
                    (
                        Token::KubernetesName(value.as_str().to_string()),
                        Self::replace_capture_by_position(caps, Some(value), "<K8S_NAME>"),
                    )
                })
            });
        }
    }

    fn angle_brackets_are_placeholders(value: &str) -> bool {
        let mut rest = value;
        while let Some(open) = rest.find(['<', '>']) {
            let after = &rest[open..];
            let Some(close) = after.find('>').filter(|_| after.starts_with('<')) else {
                return false;
            };
            let inner = &after[1..close];
            if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
                return false;
            }
            rest = &after[close + 1..];
        }
        true
    }

    fn is_compound_name(value: &str) -> bool {
        let one_placeholder = value.len() > 2
            && value.starts_with('<')
            && value.ends_with('>')
            && !value[1..value.len() - 1].contains(['<', '>']);
        !one_placeholder
            && value
                .bytes()
                .any(|b| b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'/' | b'_'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefilter_admits_each_field_form_on_its_own() {
        for line in [
            "jobName:shop-2",
            "filename=app.log",
            "Namespace:blue",
            "namespace:blue",
            "pod blue/db-2",
            r#"pod="blue/db-2""#,
            "volume oidc-token",
            r#"kube plugin type="disk""#,
            "apps/v1",
            "apps/v٣",
        ] {
            assert!(KubernetesDetector::may_match(line), "{line}");
            assert!(
                !KubernetesDetector::detect_and_replace(line).1.is_empty(),
                "{line}"
            );
        }
        assert!(!KubernetesDetector::may_match(
            r#"{"pod":{"name":"x","namespace":"y"},"path":"/var"}"#
        ));
    }

    #[test]
    fn group_version_is_one_name() {
        let (r, t) = KubernetesDetector::detect_and_replace(
            "Watching management.cattle.io/v3, Kind=Cluster and apps/v1 and cdi.kubevirt.io/v1beta1 and /v1, Kind=Service",
        );
        assert_eq!(
            r,
            "Watching <GROUP_VERSION>, Kind=Cluster and <GROUP_VERSION> and <GROUP_VERSION> and <GROUP_VERSION>, Kind=Service"
        );
        assert_eq!(t.len(), 4);
        for line in [
            "at k8s.io/api/apps/v1 x",
            "in github.com/foo/bar/v2 x",
            "SomeType/v1 x",
            "v1 to ResourceManager",
        ] {
            let (r, _) = KubernetesDetector::detect_and_replace(line);
            assert_eq!(
                r, line,
                "a /vN inside a longer path is a Go import path, not a group/version"
            );
        }
    }

    #[test]
    fn name_fields_and_multiple_plugins_keep_pass_order() {
        let (out, tokens) = KubernetesDetector::detect_and_replace(
            r#"kube filename=d-4 plugin type="x" hostName:c-3 name="b-2" Name: "a-1" plugin type="y""#,
        );
        assert_eq!(
            out,
            r#"kube filename=<K8S_NAME> plugin type="<PLUGIN>" hostName:<K8S_NAME> name="<K8S_NAME>" Name: "<K8S_NAME>" plugin type="<PLUGIN>""#
        );
        assert_eq!(
            tokens,
            vec![
                Token::PluginType("x".into()),
                Token::PluginType("y".into()),
                Token::KubernetesName("a-1".into()),
                Token::KubernetesName("b-2".into()),
                Token::KubernetesName("c-3".into()),
                Token::KubernetesName("d-4".into()),
            ]
        );
    }

    #[test]
    fn name_field_value_is_the_whole_token() {
        let (r, tokens) = KubernetesDetector::detect_and_replace(
            "volumeName:kubernetes.io/projected/<UUID>-kube-api-access-<SUFFIX> podName:<UUID> nodeName:} filename=app.log. hostname=? hostname=<FQDN> port=x:80",
        );
        assert_eq!(
            r,
            "volumeName:<K8S_NAME> podName:<UUID> nodeName:} filename=<K8S_NAME>. hostname=? hostname=<FQDN> port=x:80",
            "the value is the whole token and the placeholder adds nothing the input did not have"
        );
        assert_eq!(
            tokens,
            vec![
                Token::KubernetesName(
                    "kubernetes.io/projected/<UUID>-kube-api-access-<SUFFIX>".into()
                ),
                Token::KubernetesName("app.log".into()),
            ],
            "a name field is recorded as a name, never as a namespace"
        );
    }

    #[test]
    fn a_bare_word_name_value_stays_literal_whatever_the_line_says() {
        for line in [
            "job finished levelname=ERROR",
            "job finished levelname=ERROR via podman",
            r#"pod phase: podName: "Running""#,
            r#"app appName="kuard" ready"#,
        ] {
            let (r, tokens) = KubernetesDetector::detect_and_replace(line);
            assert_eq!(r, line, "a bare word is the event's own word: {line}");
            assert!(
                !tokens.iter().any(|t| matches!(t, Token::KubernetesName(_))),
                "{line}: {tokens:?}"
            );
        }
    }

    #[test]
    fn a_compound_name_value_folds_with_or_without_a_kubernetes_word() {
        let cases = [
            (
                "upload done filename=report.txt",
                "upload done filename=<K8S_NAME>",
                "report.txt",
            ),
            (
                "upload done filename=report.txt via podman",
                "upload done filename=<K8S_NAME> via podman",
                "report.txt",
            ),
            (
                "reload endpointName=shop/web-b2 ok",
                "reload endpointName=<K8S_NAME> ok",
                "shop/web-b2",
            ),
            (
                "reload endpointName=kube-ops/web-a1 ok",
                "reload endpointName=<K8S_NAME> ok",
                "kube-ops/web-a1",
            ),
            (
                r#"host hostName: "node_3" up"#,
                r#"host hostName: "<K8S_NAME>" up"#,
                "node_3",
            ),
            (
                "worker workerName:w7 up",
                "worker workerName:<K8S_NAME> up",
                "w7",
            ),
        ];
        for (input, expected, value) in cases {
            let (r, tokens) = KubernetesDetector::detect_and_replace(input);
            assert_eq!(r, expected, "input: {input}");
            assert_eq!(
                tokens,
                vec![Token::KubernetesName(value.into())],
                "input: {input}"
            );
        }
    }

    #[test]
    fn a_name_value_that_is_one_placeholder_is_left_alone() {
        for line in [
            r#"host hostName="<IP_ADDR>" up"#,
            r#"host hostName: "<K8S_NAME>" up"#,
        ] {
            let (r, tokens) = KubernetesDetector::detect_and_replace(line);
            assert_eq!(r, line, "{line}");
            assert!(tokens.is_empty(), "{line}: {tokens:?}");
        }
        let (r, tokens) =
            KubernetesDetector::detect_and_replace(r#"host hostName="<IP_ADDR>-b" up"#);
        assert_eq!(r, r#"host hostName="<K8S_NAME>" up"#);
        assert_eq!(tokens, vec![Token::KubernetesName("<IP_ADDR>-b".into())]);
    }

    #[test]
    fn a_one_character_namespace_folds_like_any_other() {
        let (r, tokens) = KubernetesDetector::detect_and_replace("for pod a/web-0: failed");
        assert_eq!(r, "for pod <NAMESPACE>/<POD_NAME>: failed");
        assert!(
            tokens.contains(&Token::KubernetesNamespace("a".into())),
            "{tokens:?}"
        );
    }

    #[test]
    fn a_capitalised_namespace_field_alone_is_a_kubernetes_line() {
        let (r, tokens) = KubernetesDetector::detect_and_replace("Namespace:team-blue ready");
        assert_eq!(r, "Namespace:<NAMESPACE> ready");
        assert_eq!(tokens, vec![Token::KubernetesNamespace("team-blue".into())]);
    }

    #[test]
    fn a_key_ending_in_name_is_not_a_pod_name_field() {
        let (r, tokens) = KubernetesDetector::detect_and_replace("mount volumeName:data-disk ok");
        assert_eq!(r, "mount volumeName:<K8S_NAME> ok");
        assert_eq!(tokens, vec![Token::KubernetesName("data-disk".into())]);
    }

    #[test]
    fn an_unquoted_name_value_may_start_with_a_placeholder() {
        let (r, tokens) = KubernetesDetector::detect_and_replace("host hostName=<IP_ADDR>-b up");
        assert_eq!(r, "host hostName=<K8S_NAME> up");
        assert_eq!(tokens, vec![Token::KubernetesName("<IP_ADDR>-b".into())]);
        let line = "host hostName=<IP_ADDR> up";
        assert_eq!(KubernetesDetector::detect_and_replace(line).0, line);
    }

    #[test]
    fn a_name_value_with_markup_is_never_a_kubernetes_name() {
        for line in [
            "GET /p?name=<b>x-1</b> 400",
            "GET /p?name=<IP_ADDR>-<b>x-1 400",
            r#"GET /p?name="<i>x-1</i>" 400"#,
        ] {
            let (r, tokens) = KubernetesDetector::detect_and_replace(line);
            assert_eq!(r, line);
            assert!(tokens.is_empty(), "{line}: {tokens:?}");
        }
    }

    #[test]
    fn test_namespace_normalization() {
        let text = "Error preparing data for projected volume kube-api-access-abc123 for pod gpu-operator/worker-xyz: failed";
        let (result, tokens) = KubernetesDetector::detect_and_replace(text);

        assert!(result.contains("pod <NAMESPACE>/"));
        assert!(!result.contains("gpu-operator"));
        assert!(
            tokens
                .iter()
                .any(|t| matches!(t, Token::KubernetesNamespace(_)))
        );
    }

    #[test]
    fn test_volume_normalization() {
        let text = r#"volume "grafana-token" and volume "db-secret" failed"#;
        let (result, tokens) = KubernetesDetector::detect_and_replace(text);
        assert_eq!(
            result,
            r#"volume "<VOLUME_NAME>" and volume "<VOLUME_NAME>" failed"#
        );
        assert_eq!(tokens.len(), 2);
    }

    #[test]
    fn kube_api_access_is_left_to_the_name_detector() {
        let text = r#"volume "kube-api-access-abc12" and volume kube-api-access-def34 failed"#;
        let (result, tokens) = KubernetesDetector::detect_and_replace(text);
        assert_eq!(
            result, text,
            "a placeholder here would leave kube-api-access-<SUFFIX>abc12, a template of nothing"
        );
        assert!(tokens.is_empty(), "{tokens:?}");
    }

    #[test]
    fn plugin_type_folds_only_behind_a_kubernetes_indicator() {
        let text = r#"plugin type="cilium-cni" failed"#;
        let (result, tokens) = KubernetesDetector::detect_and_replace(text);

        assert_eq!(
            result, text,
            "no kube/namespace/pod/volume//v indicator: the line is returned unchanged"
        );
        assert!(tokens.is_empty());

        let text_with_kube = r#"kube plugin type="cilium-cni" failed"#;
        let (result2, tokens2) = KubernetesDetector::detect_and_replace(text_with_kube);
        assert!(result2.contains(r#"plugin type="<PLUGIN>""#));
        assert!(tokens2.iter().any(|t| matches!(t, Token::PluginType(_))));
    }

    #[test]
    fn namespace_slash_pod_folds_both_slots() {
        let text = "Error preparing data for pod kube-system/nginx-abc123: failed";
        let (result, tokens) = KubernetesDetector::detect_and_replace(text);
        assert_eq!(
            result,
            "Error preparing data for pod <NAMESPACE>/<POD_NAME>: failed"
        );
        assert_eq!(
            tokens,
            vec![
                Token::PodName("nginx-abc123".into()),
                Token::KubernetesNamespace("kube-system".into()),
            ]
        );
    }

    #[test]
    fn mixed_pod_and_namespace_fields_keep_pass_order() {
        let (out, tokens) = KubernetesDetector::detect_and_replace(
            r#"pod="east/two" namespace:green pod west/one Name:web-0 Namespace:blue pod=cmd_core(<UUID>)"#,
        );
        assert_eq!(
            out,
            r#"pod="<NAMESPACE>/<POD_NAME>" namespace:<NAMESPACE> pod <NAMESPACE>/<POD_NAME> Name:<POD_NAME> Namespace:<NAMESPACE> pod=cmd_<NAMESPACE>(<UUID>)"#
        );
        assert_eq!(
            tokens,
            vec![
                Token::PodName("web-0".into()),
                Token::PodName("one".into()),
                Token::PodName("two".into()),
                Token::KubernetesNamespace("blue".into()),
                Token::KubernetesNamespace("green".into()),
                Token::KubernetesNamespace("west".into()),
                Token::KubernetesNamespace("east".into()),
                Token::KubernetesNamespace("core".into()),
            ]
        );
    }

    #[test]
    fn pods_fold_before_namespaces() {
        let text = "for pod shop/web-x4q7c: failed".to_string();
        let (pods_first, _) = KubernetesDetector::normalize_namespaces(
            KubernetesDetector::normalize_pod_names(text.clone()).0,
        );
        assert_eq!(pods_first, "for pod <NAMESPACE>/<POD_NAME>: failed");
        let (namespaces_first, _) = KubernetesDetector::normalize_pod_names(
            KubernetesDetector::normalize_namespaces(text.clone()).0,
        );
        assert_eq!(
            namespaces_first, "for pod <NAMESPACE>/web-x4q7c: failed",
            "the pod regex cannot see its slot once the namespace is a placeholder"
        );
        assert_eq!(KubernetesDetector::detect_and_replace(&text).0, pods_first);
    }

    #[test]
    fn test_volume_name_kube_api_access() {
        let text = "volume \"kube-api-access-def456\" (projected) failed to mount for pod kube-system/test-pod";
        let (result, tokens) = KubernetesDetector::detect_and_replace(text);
        assert!(
            !tokens.is_empty(),
            "should detect k8s patterns, got: {result}"
        );
    }

    #[test]
    fn test_no_detection_without_k8s_indicators() {
        let text = "just a plain log line with nothing kubernetes about it";
        let (result, tokens) = KubernetesDetector::detect_and_replace(text);
        assert!(tokens.is_empty(), "should detect nothing k8s");
        assert_eq!(result, text);
    }

    #[test]
    fn a_name_field_folds_its_pod_group() {
        let text = "pod Name:nginx-abc123 failed";
        let (result, tokens) = KubernetesDetector::detect_and_replace(text);
        assert!(
            tokens.iter().any(|t| matches!(t, Token::PodName(_))),
            "Should detect pod name, tokens: {tokens:?}"
        );
        assert!(
            result.contains("<POD_NAME>"),
            "Should replace pod name: {result}"
        );
    }

    #[test]
    fn any_namespace_in_a_namespace_slot_is_normalized() {
        let cases = [
            (
                "Error for pod my-custom-ns/nginx-abc123: failed",
                "Error for pod <NAMESPACE>/<POD_NAME>: failed",
            ),
            (
                r#"volume started" pod="shop/web-7d4b9c2f8e-x4q7c""#,
                r#"volume started" pod="<NAMESPACE>/<POD_NAME>""#,
            ),
            (
                "container=agent pod=web-x4q7c_shop(<UUID>)",
                "container=agent pod=web-x4q7c_<NAMESPACE>(<UUID>)",
            ),
            (
                "Error for pod shop/shop: failed",
                "Error for pod <NAMESPACE>/<POD_NAME>: failed",
            ),
        ];
        for (input, expected) in cases {
            let (result, tokens) = KubernetesDetector::detect_and_replace(input);
            assert_eq!(
                result, expected,
                "each slot is replaced once, by position, even when the namespace is the pod name: {input}"
            );
            assert!(
                tokens
                    .iter()
                    .any(|t| matches!(t, Token::KubernetesNamespace(_))),
                "no namespace token for {input}"
            );
        }
    }

    #[test]
    fn pod_slot_folds_every_pod_kind() {
        let cases = [
            (
                "for pod db/db-0: failed",
                "for pod <NAMESPACE>/<POD_NAME>: failed",
            ),
            (
                "for pod sys/etcd-node3 ok",
                "for pod <NAMESPACE>/<POD_NAME> ok",
            ),
            (
                r#"ok" pod="web/web-<HASH>-hcwqj""#,
                r#"ok" pod="<NAMESPACE>/<POD_NAME>""#,
            ),
            (
                "for pod web/web-<NUMBER>-deploy-<HASH>-x4q7c: failed",
                "for pod <NAMESPACE>/<POD_NAME>: failed",
            ),
        ];
        for (input, expected) in cases {
            let (result, tokens) = KubernetesDetector::detect_and_replace(input);
            assert_eq!(result, expected, "input: {input}");
            assert!(
                tokens.iter().any(|t| matches!(t, Token::PodName(_))),
                "no pod token for {input}"
            );
        }
    }

    #[test]
    fn underscore_call_is_not_a_namespace() {
        let text = "kubelet jk2_init() Found child; pam_unix(cron:session): opened";
        let (result, tokens) = KubernetesDetector::detect_and_replace(text);
        assert_eq!(
            result, text,
            "jk2_init() and pam_unix( are function names, not a kubelet pod=name_ns( reference"
        );
        assert!(tokens.is_empty(), "{tokens:?}");
    }
}
