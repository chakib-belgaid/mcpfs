use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::{mcp, tree};

const LEGACY_TOKEN_ENV: &str = "MCPFS_BEARER_TOKEN";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum ToolPolicy {
    #[default]
    Unlimited,
    InspectOnly,
    Budget(u64),
}

fn uri_matches(rule: &str, uri: &str) -> bool {
    if rule.contains(['?', '#']) {
        return uri == rule;
    }
    if rule.ends_with("://") {
        return uri.starts_with(rule);
    }
    if rule.ends_with('/') {
        return uri
            .strip_prefix(rule)
            .is_some_and(|rest| !rest.starts_with(['?', '#']));
    }
    uri == rule
        || uri
            .strip_prefix(rule)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Policy {
    pub(crate) allow_tools: HashSet<String>,
    pub(crate) deny_tools: HashSet<String>,
    pub(crate) allow_resources: HashSet<String>,
    pub(crate) deny_resources: HashSet<String>,
    pub(crate) read_only_tools: bool,
    pub(crate) no_exec_tools: HashSet<String>,
    pub(crate) default_tool_calls: Option<u64>,
    pub(crate) tool_call_limits: HashMap<String, u64>,
}

impl Policy {
    pub(crate) fn allows_tool(&self, name: &str) -> bool {
        !self.deny_tools.contains(name)
            && (self.allow_tools.is_empty() || self.allow_tools.contains(name))
    }

    fn is_resource_denied(&self, uri: &str) -> bool {
        self.deny_resources
            .iter()
            .any(|rule| uri_matches(rule, uri))
    }

    fn allows_resource(&self, uri: &str) -> bool {
        !self.is_resource_denied(uri)
            && (self.allow_resources.is_empty()
                || self
                    .allow_resources
                    .iter()
                    .any(|rule| uri_matches(rule, uri)))
    }

    pub(crate) fn allows_resource_under(&self, dir_uri: &str) -> bool {
        if self.is_resource_denied(dir_uri) {
            return false;
        }
        if self.allow_resources.is_empty() {
            return true;
        }
        self.allow_resources.iter().any(|rule| {
            !self.is_resource_denied(rule)
                && (uri_matches(rule, dir_uri) || uri_matches(dir_uri, rule))
        })
    }

    pub(crate) fn tool_policy(&self, name: &str) -> ToolPolicy {
        if self.read_only_tools || self.no_exec_tools.contains(name) {
            ToolPolicy::InspectOnly
        } else if let Some(&limit) = self
            .tool_call_limits
            .get(name)
            .or(self.default_tool_calls.as_ref())
        {
            ToolPolicy::Budget(limit)
        } else {
            ToolPolicy::Unlimited
        }
    }

    pub(crate) fn unmatched_tool_warnings(
        &self,
        label: &str,
        advertised: &HashSet<&str>,
    ) -> Vec<String> {
        let mut warnings = Vec::new();
        let mut check = |flag: &str, names: Vec<&str>| {
            let mut missing: Vec<_> = names
                .into_iter()
                .filter(|name| !advertised.contains(name))
                .collect();
            missing.sort_unstable();
            for name in missing {
                warnings.push(format!(
                    "mcpfs: {label}: {flag} '{name}' matched no advertised tool"
                ));
            }
        };
        check(
            "--allow-tool",
            self.allow_tools.iter().map(String::as_str).collect(),
        );
        check(
            "--deny-tool",
            self.deny_tools.iter().map(String::as_str).collect(),
        );
        check(
            "--no-exec-tool",
            self.no_exec_tools.iter().map(String::as_str).collect(),
        );
        check(
            "--max-tool-calls",
            self.tool_call_limits.keys().map(String::as_str).collect(),
        );
        warnings
    }
}

pub(crate) struct ResourceDiscovery<'a> {
    policy: &'a Policy,
    unmatched_allow: Vec<&'a str>,
    unmatched_deny: Vec<&'a str>,
}

impl<'a> ResourceDiscovery<'a> {
    pub(crate) fn new(policy: &'a Policy) -> Self {
        Self {
            policy,
            unmatched_allow: policy.allow_resources.iter().map(String::as_str).collect(),
            unmatched_deny: policy.deny_resources.iter().map(String::as_str).collect(),
        }
    }

    pub(crate) fn include(&mut self, uri: &str) -> bool {
        self.unmatched_allow.retain(|rule| !uri_matches(rule, uri));
        self.unmatched_deny.retain(|rule| !uri_matches(rule, uri));
        self.policy.allows_resource(uri)
    }

    pub(crate) fn allows_under(&self, directory: &str) -> bool {
        self.policy.allows_resource_under(directory)
    }

    pub(crate) fn warn_unmatched(self, label: &str) {
        for (flag, mut rules) in [
            ("--allow-resource", self.unmatched_allow),
            ("--deny-resource", self.unmatched_deny),
        ] {
            rules.sort_unstable();
            for rule in rules {
                eprintln!("mcpfs: {label}: {flag} '{rule}' matched no discovered resource URI");
            }
        }
    }
}

fn value_option(arg: &str) -> Option<(&str, Option<&str>)> {
    let (flag, value) = arg
        .split_once('=')
        .map_or((arg, None), |(flag, value)| (flag, Some(value)));
    matches!(
        flag,
        "--resource"
            | "--allow-tool"
            | "--deny-tool"
            | "--allow-resource"
            | "--deny-resource"
            | "--no-exec-tool"
            | "--max-tool-calls"
            | "--bearer-token-env"
    )
    .then_some((flag, value))
}

fn is_mount_option(arg: &OsStr) -> bool {
    arg.to_str().is_some_and(|arg| {
        matches!(arg, "--" | "--command" | "--server" | "--read-only-tools")
            || value_option(arg).is_some()
    })
}

fn utf8_value<'a>(flag: &str, value: &'a OsStr) -> Result<&'a str> {
    let text = value
        .to_str()
        .with_context(|| format!("{flag} value must be UTF-8"))?;
    ensure!(!text.is_empty(), "{flag} requires a non-empty value");
    Ok(text)
}

pub struct Server {
    name: Option<String>,
    uri: String,
    resources: Vec<String>,
    policy: Policy,
    token_env: Option<String>,
    command: Vec<OsString>,
}

impl Server {
    fn parse(name: Option<String>, uri: &OsStr, mut options: &[OsString]) -> Result<Self> {
        let uri = uri.to_str().context("server URI must be UTF-8")?.into();
        let command_flag = if name.is_some() { "--command" } else { "--" };
        let mut server = Self {
            name,
            uri,
            resources: Vec::new(),
            policy: Policy::default(),
            token_env: None,
            command: Vec::new(),
        };
        while let Some((arg, tail)) = options.split_first() {
            if arg == command_flag {
                ensure!(
                    !tail.is_empty() || server.name.is_none(),
                    "--command requires a program"
                );
                server.command = tail.to_vec();
                break;
            }
            if arg == "--read-only-tools" {
                server.policy.read_only_tools = true;
                options = tail;
                continue;
            }

            let (flag, inline_value) = arg
                .to_str()
                .and_then(value_option)
                .context("expected MCP server options")?;
            let value = if let Some(value) = inline_value {
                options = tail;
                OsStr::new(value)
            } else {
                let (value, rest) = tail
                    .split_first()
                    .filter(|(value, _)| !is_mount_option(value))
                    .with_context(|| format!("{flag} requires a value"))?;
                options = rest;
                value.as_os_str()
            };

            match flag {
                "--resource" => {
                    let resource = value.to_str().context("resource URI must be UTF-8")?;
                    server.resources.push(resource.into());
                }
                "--allow-tool" => {
                    server
                        .policy
                        .allow_tools
                        .insert(utf8_value(flag, value)?.into());
                }
                "--deny-tool" => {
                    server
                        .policy
                        .deny_tools
                        .insert(utf8_value(flag, value)?.into());
                }
                "--allow-resource" => {
                    server
                        .policy
                        .allow_resources
                        .insert(utf8_value(flag, value)?.into());
                }
                "--deny-resource" => {
                    server
                        .policy
                        .deny_resources
                        .insert(utf8_value(flag, value)?.into());
                }
                "--no-exec-tool" => {
                    server
                        .policy
                        .no_exec_tools
                        .insert(utf8_value(flag, value)?.into());
                }
                "--max-tool-calls" => {
                    let spec = utf8_value(flag, value)?;
                    if let Some((tool_name, count)) = spec.rsplit_once('=') {
                        ensure!(!tool_name.is_empty(), "invalid --max-tool-calls tool name");
                        let limit: u64 = count.parse().context("invalid --max-tool-calls count")?;
                        ensure!(
                            server
                                .policy
                                .tool_call_limits
                                .insert(tool_name.into(), limit)
                                .is_none(),
                            "duplicate --max-tool-calls for {tool_name}"
                        );
                    } else {
                        ensure!(
                            server.policy.default_tool_calls.is_none(),
                            "duplicate default --max-tool-calls"
                        );
                        let limit: u64 = spec.parse().context("invalid --max-tool-calls count")?;
                        server.policy.default_tool_calls = Some(limit);
                    }
                }
                "--bearer-token-env" if server.name.is_some() => {
                    ensure!(
                        server.uri != "stdio://",
                        "--bearer-token-env is only valid for HTTP servers"
                    );
                    ensure!(server.token_env.is_none(), "duplicate --bearer-token-env");
                    let env = value
                        .to_str()
                        .context("environment variable name must be UTF-8")?;
                    ensure!(
                        !env.is_empty() && !env.contains(['=', '\0']),
                        "invalid bearer token environment variable name"
                    );
                    server.token_env = Some(env.into());
                }
                _ => bail!("expected MCP server options"),
            }
        }
        if server.name.is_some() {
            if server.uri == "stdio://" {
                ensure!(
                    !server.command.is_empty(),
                    "stdio:// requires --command PROGRAM [ARGS...]"
                );
            } else {
                ensure!(
                    server.command.is_empty(),
                    "--command is only valid for stdio://"
                );
            }
        }
        Ok(server)
    }

    fn bearer_token(&self) -> Result<Option<String>> {
        if let Some(env) = &self.token_env {
            let token =
                std::env::var(env).with_context(|| format!("reading bearer token from {env}"))?;
            ensure!(
                !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic()),
                "invalid bearer token in {env}"
            );
            Ok(Some(token))
        } else if self.name.is_none() && self.uri != "stdio://" {
            Ok(std::env::var(LEGACY_TOKEN_ENV).ok())
        } else {
            Ok(None)
        }
    }
}

pub fn parse_mount(args: &[OsString]) -> Result<(&Path, Vec<Server>)> {
    match args {
        [mount, flag, specs @ ..] if flag == "--server" => {
            let mut names = HashSet::new();
            let mut servers = Vec::new();
            for spec in specs.split(|arg| arg == "--server") {
                let [name, uri, options @ ..] = spec else {
                    bail!("--server requires NAME and URI");
                };
                let name = name.to_str().context("server name must be UTF-8")?;
                ensure!(!name.is_empty(), "server name must not be empty");
                ensure!(names.insert(name), "duplicate server name {name}");
                servers.push(Server::parse(Some(name.into()), uri, options)?);
            }
            Ok((Path::new(mount), servers))
        }
        [uri, mount, options @ ..] => {
            Ok((Path::new(mount), vec![Server::parse(None, uri, options)?]))
        }
        _ => bail!("expected MCP server options"),
    }
}

struct StartupFailure {
    error: anyhow::Error,
    service: Option<Box<mcp::Session>>,
}

async fn start_server(
    server: Server,
    token: Option<String>,
    token_envs: &[String],
    mut cancelled: watch::Receiver<()>,
    helper: &Path,
    paths: tree::Paths,
) -> Result<(Option<String>, tree::Tree, mcp::Session), StartupFailure> {
    let label = server.name.as_deref().unwrap_or("MCP server");
    let connect = mcp::connect(&server.uri, &server.command, token.as_deref(), token_envs);
    let service = tokio::select! {
        biased;
        _ = cancelled.changed() => Err(anyhow!("startup cancelled")),
        result = connect => result.with_context(|| format!("connecting to {label}")),
    }
    .map_err(|error| StartupFailure {
        error,
        service: None,
    })?;
    let discover = async {
        tokio::time::timeout(
            mcp::TIMEOUT,
            mcp::catalog(
                label,
                service.peer(),
                &server.resources,
                &server.policy,
                helper,
                paths,
            ),
        )
        .await?
    };
    let tree = tokio::select! {
        biased;
        _ = cancelled.changed() => Err(anyhow!("startup cancelled")),
        result = discover => result.with_context(|| format!("discovering {label}")),
    };
    match tree {
        Ok(tree) => Ok((server.name, tree, service)),
        Err(error) => Err(StartupFailure {
            error,
            service: Some(Box::new(service)),
        }),
    }
}

/// Keeps the MCP clients and their resource watchers alive for a mounted VFS.
pub struct Sessions(pub(crate) Vec<mcp::Session>);

impl Sessions {
    pub async fn shutdown(self) -> Result<()> {
        stop_servers(self.0).await
    }
}

async fn stop_servers(services: Vec<mcp::Session>) -> Result<()> {
    let mut pending = JoinSet::new();
    for service in services {
        pending.spawn(service.cancel());
    }
    let mut stopped = Ok(());
    while let Some(result) = pending.join_next().await {
        stopped = stopped.and(result.and_then(|result| result).map(|_| ()));
    }
    stopped.context("closing MCP sessions")
}

pub(crate) async fn start_servers(
    servers: Vec<Server>,
    helper: &Path,
) -> Result<(tree::Tree, Sessions)> {
    ensure!(!servers.is_empty(), "at least one MCP server is required");
    ensure!(
        servers.len() == 1 || servers.iter().all(|server| server.name.is_some()),
        "multiple MCP servers require names"
    );
    let paths = tree::Paths::for_mount(servers.len(), servers[0].name.is_some())?;
    let helper: Arc<Path> = Arc::from(helper);
    let tokens: Vec<_> = servers
        .iter()
        .map(Server::bearer_token)
        .collect::<Result<_>>()?;
    // The transport also removes the legacy global key from stdio children.
    let token_envs: Arc<[String]> = servers
        .iter()
        .filter_map(|server| server.token_env.clone())
        .collect();
    let (cancel, cancelled) = watch::channel(());
    let mut pending = JoinSet::new();
    for (index, ((server, token), paths)) in servers.into_iter().zip(tokens).zip(paths).enumerate()
    {
        let token_envs = token_envs.clone();
        let cancelled = cancelled.clone();
        let helper = helper.clone();
        pending.spawn(async move {
            (
                index,
                start_server(server, token, &token_envs, cancelled, &helper, paths).await,
            )
        });
    }
    let mut started = Vec::new();
    let mut failure = None;
    let mut incomplete = Vec::new();
    while let Some(result) = pending.join_next().await {
        let error = match result {
            Ok((index, Ok(server))) => {
                started.push((index, server));
                continue;
            }
            Ok((_, Err(StartupFailure { error, service }))) => {
                incomplete.extend(service.map(|service| *service));
                error
            }
            Err(error) => error.into(),
        };
        if failure.is_none() {
            failure = Some(error);
            cancel.send_replace(());
        }
    }
    if let Some(error) = failure {
        incomplete.extend(started.into_iter().map(|(_, (_, _, service))| service));
        let _ = stop_servers(incomplete).await;
        return Err(error);
    }
    // The merged tree records each backend by its position in the services slice.
    started.sort_unstable_by_key(|(index, _)| *index);
    let (mut catalogs, services): (Vec<_>, Vec<_>) = started
        .into_iter()
        .map(|(_, (name, tree, service))| ((name, tree), service))
        .unzip();
    let tree = if catalogs.len() == 1 && catalogs[0].0.is_none() {
        Ok(catalogs.pop().unwrap().1)
    } else {
        tree::Tree::merge(
            catalogs
                .into_iter()
                .map(|(name, tree)| (name.expect("server names in a named mount"), tree))
                .collect(),
        )
    };
    let tree = tree.and_then(|mut tree| {
        tree.add_search(&helper)?;
        Ok(tree)
    });
    match tree {
        Ok(tree) => {
            for service in &services {
                mcp::watch_resources(service);
            }
            Ok((tree, Sessions(services)))
        }
        Err(error) => {
            let _ = stop_servers(services).await;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_rules_match_schemes_paths_and_suffixes() {
        for (rule, uri, expected) in [
            ("skill://", "skill://live/SKILL.md", true),
            ("foo://", "foo://a/b?x=1#section", true),
            ("foo://", "foobar://a/b", false),
            ("file://", "file:///docs/a", true),
            ("file:///", "file:///docs/a", true),
            ("file:///", "file://host/docs/a", false),
            ("foo://a/b/", "foo://a/b", false),
            ("foo://a/b/", "foo://a/b/", true),
            ("foo://a/b/", "foo://a/b/c", true),
            ("foo://a/b/", "foo://a/b/c?x=1", true),
            ("foo://a/b/", "foo://a/b/?x=1", false),
            ("foo://a/b/", "foo://a/b/#section", false),
            ("foo://a/b/", "foo://a/bc", false),
            ("foo://a/b//", "foo://a/b/", false),
            ("foo://a/b//", "foo://a/b//c", true),
            ("foo://a/b", "foo://a/b?x=1", false),
            ("foo://a/b", "foo://a/b#section", false),
            ("foo://a/b", "foo://a/b/c?x=1", true),
            ("foo://a/b?x=1", "foo://a/b?x=1", true),
            ("foo://a/b?x=1", "foo://a/b?x=1/c", false),
            ("foo://a/b#section/", "foo://a/b#section", false),
        ] {
            assert_eq!(uri_matches(rule, uri), expected, "{rule:?} vs {uri:?}");
        }
    }

    #[test]
    fn skill_walk_respects_the_same_trailing_slash_rules_as_resource_filters() {
        let policy = Policy {
            allow_resources: HashSet::from(["skill://live/refs/".into()]),
            deny_resources: HashSet::from(["skill://live/refs//".into()]),
            ..Policy::default()
        };
        assert!(policy.allows_resource_under("skill://live"));
        assert!(policy.allows_resource_under("skill://live/refs"));
        assert!(!policy.allows_resource("skill://live/refs"));
        assert!(policy.allows_resource("skill://live/refs/"));
        assert!(policy.allows_resource("skill://live/refs/today"));
        assert!(!policy.allows_resource("skill://live/refs//private"));

        let deny_children = Policy {
            deny_resources: HashSet::from(["skill://live/refs/".into()]),
            ..Policy::default()
        };
        assert!(deny_children.allows_resource_under("skill://live"));
        assert!(deny_children.allows_resource_under("skill://live/refs"));
        assert!(!deny_children.allows_resource_under("skill://live/refs/child"));
        assert!(deny_children.allows_resource("skill://live/refs"));
        assert!(!deny_children.allows_resource("skill://live/refs/"));
        assert!(deny_children.allows_resource("skill://live/refs/?x=1"));
        assert!(!deny_children.allows_resource("skill://live/refs/today"));
    }

    #[test]
    fn mount_value_options_reject_a_missing_value_before_another_option() {
        for (flag, next) in [
            ("--deny-tool", Some("--read-only-tools")),
            ("--allow-tool", Some("--deny-tool")),
            ("--allow-resource", Some("--deny-resource=skill://")),
            ("--deny-resource", Some("--command")),
            ("--no-exec-tool", Some("--")),
            ("--max-tool-calls", None),
            ("--resource", Some("--read-only-tools")),
        ] {
            let args: Vec<OsString> = ["https://example.com/mcp", "/mount", flag]
                .into_iter()
                .chain(next)
                .map(OsString::from)
                .collect();
            let error = parse_mount(&args).err().expect("missing option value");
            assert_eq!(error.to_string(), format!("{flag} requires a value"));
        }

        let args = [
            "/mount",
            "--server",
            "alpha",
            "https://example.com/mcp",
            "--bearer-token-env",
            "--server",
            "beta",
            "https://example.org/mcp",
        ]
        .map(OsString::from);
        let error = parse_mount(&args)
            .err()
            .expect("missing token environment variable");
        assert_eq!(error.to_string(), "--bearer-token-env requires a value");
    }

    #[test]
    fn mount_value_options_accept_explicit_flag_names_and_preserve_command_arguments() {
        let args = [
            "/mount",
            "--server",
            "local",
            "stdio://",
            "--deny-tool=--read-only-tools",
            "--no-exec-tool",
            "--some-tool",
            "--max-tool-calls=a=b=3",
            "--allow-resource=foo://a?x=1",
            "--command",
            "fixture",
            "--deny-tool",
            "--read-only-tools",
        ]
        .map(OsString::from);
        let (_, servers) = parse_mount(&args).unwrap();
        let server = &servers[0];
        assert!(!server.policy.allows_tool("--read-only-tools"));
        assert_eq!(
            server.policy.tool_policy("--some-tool"),
            ToolPolicy::InspectOnly
        );
        assert_eq!(server.policy.tool_policy("a=b"), ToolPolicy::Budget(3));
        assert!(server.policy.allows_resource("foo://a?x=1"));
        assert_eq!(
            server.command,
            ["fixture", "--deny-tool", "--read-only-tools"]
        );
    }

    #[tokio::test]
    async fn failed_server_cancels_pending_startup() {
        let args = [
            "/mount",
            "--server",
            "unresponsive",
            "stdio://",
            "--command",
            "/bin/sh",
            "-c",
            "while IFS= read -r line; do :; done",
            "--server",
            "invalid",
            "bad://unsupported",
        ]
        .map(OsString::from);
        let (_, servers) = parse_mount(&args).unwrap();
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            start_servers(servers, Path::new("mcpfs")),
        )
        .await
        .expect("failure should cancel the unresponsive peer")
        .err()
        .expect("invalid endpoint must fail");
        assert_eq!(error.to_string(), "connecting to invalid");
    }

    #[test]
    fn mount_options_are_scoped_to_their_server() {
        let args = [
            "/mount",
            "--server",
            "local",
            "stdio://",
            "--resource",
            "file://a",
            "--command",
            "fixture",
            "--flag",
            "literal",
            "--server",
            "tools",
            "https://example.com/mcp",
            "--bearer-token-env",
            "MCP_REMOTE_TOKEN",
            "--resource",
            "file://b",
        ]
        .map(OsString::from);
        let (mountpoint, servers) = parse_mount(&args).unwrap();
        assert_eq!(mountpoint, Path::new("/mount"));
        let [local, remote] = servers.as_slice() else {
            panic!("expected two servers");
        };
        assert_eq!(local.name.as_deref(), Some("local"));
        assert_eq!(local.uri, "stdio://");
        assert_eq!(local.resources, ["file://a"]);
        assert_eq!(local.command, ["fixture", "--flag", "literal"]);
        assert_eq!(remote.name.as_deref(), Some("tools"));
        assert_eq!(remote.uri, "https://example.com/mcp");
        assert_eq!(remote.resources, ["file://b"]);
        assert_eq!(remote.token_env.as_deref(), Some("MCP_REMOTE_TOKEN"));
        assert!(remote.command.is_empty());
    }

    #[test]
    fn legacy_mount_options_keep_the_single_server_layout() {
        let args = [
            "stdio://",
            "/mount",
            "--resource",
            "file://a",
            "--",
            "fixture",
        ]
        .map(OsString::from);
        let (mountpoint, servers) = parse_mount(&args).unwrap();
        assert_eq!(mountpoint, Path::new("/mount"));
        assert_eq!(servers[0].name, None);
        assert_eq!(servers[0].resources, ["file://a"]);
        assert_eq!(servers[0].command, ["fixture"]);
    }

    #[test]
    fn named_mount_rejects_duplicate_names() {
        let args = [
            "/mount",
            "--server",
            "same",
            "https://example.com/mcp",
            "--server",
            "same",
            "https://example.com/mcp",
        ]
        .map(OsString::from);
        assert!(
            parse_mount(&args)
                .err()
                .unwrap()
                .to_string()
                .contains("duplicate server name")
        );
    }

    #[test]
    fn catalog_filter_and_budget_options_are_scoped_and_validated() {
        let args = [
            "/mount",
            "--server",
            "alpha",
            "stdio://",
            "--allow-tool",
            "do_stuff",
            "--allow-tool",
            "secret",
            "--deny-tool",
            "secret",
            "--allow-resource",
            "foo://a/b/c",
            "--allow-resource",
            "foo://a/private",
            "--deny-resource",
            "foo://a/private",
            "--no-exec-tool",
            "inspect",
            "--max-tool-calls",
            "5",
            "--max-tool-calls",
            "do_stuff=2",
            "--max-tool-calls",
            "inspect=9",
            "--max-tool-calls",
            "a=b=3",
            "--command",
            "fixture",
            "--server",
            "beta",
            "https://example.com/mcp",
            "--read-only-tools",
            "--max-tool-calls",
            "10",
        ]
        .map(OsString::from);
        let (_, servers) = parse_mount(&args).unwrap();
        let [alpha, beta] = servers.as_slice() else {
            panic!("expected two servers");
        };

        assert!(alpha.policy.allows_tool("do_stuff"));
        assert!(!alpha.policy.allows_tool("secret"));
        assert!(!alpha.policy.allows_tool("other"));
        assert!(alpha.policy.allows_resource("foo://a/b/c"));
        assert!(alpha.policy.allows_resource("foo://a/b/c/nested"));
        assert!(!alpha.policy.allows_resource("foo://a/b/c2"));
        assert!(!alpha.policy.allows_resource("foo://a/private"));
        assert!(!alpha.policy.allows_resource("foo://a/private/secret"));
        assert!(!alpha.policy.allows_resource("foo://a/other"));
        assert!(alpha.policy.allows_resource_under("foo://a"));
        assert!(!alpha.policy.allows_resource_under("foo://a/private"));
        assert!(!alpha.policy.allows_resource_under("skill://live"));
        assert_eq!(alpha.policy.tool_policy("do_stuff"), ToolPolicy::Budget(2));
        assert_eq!(alpha.policy.tool_policy("a=b"), ToolPolicy::Budget(3));
        assert_eq!(alpha.policy.tool_policy("other"), ToolPolicy::Budget(5));
        assert_eq!(alpha.policy.tool_policy("inspect"), ToolPolicy::InspectOnly);

        let advertised = HashSet::from(["do_stuff", "secret"]);
        assert_eq!(
            alpha.policy.unmatched_tool_warnings("alpha", &advertised),
            [
                "mcpfs: alpha: --no-exec-tool 'inspect' matched no advertised tool",
                "mcpfs: alpha: --max-tool-calls 'a=b' matched no advertised tool",
                "mcpfs: alpha: --max-tool-calls 'inspect' matched no advertised tool",
            ]
        );

        assert!(beta.policy.allows_tool("anything"));
        assert_eq!(beta.policy.tool_policy("anything"), ToolPolicy::InspectOnly);

        // A trailing slash sets the match boundary for both allow and deny rules.
        let dir_policy = Policy {
            allow_resources: HashSet::from(["skill://live/".into()]),
            deny_resources: HashSet::from(["skill://live/refs/".into()]),
            ..Policy::default()
        };
        assert!(!dir_policy.allows_resource("skill://live"));
        assert!(dir_policy.allows_resource("skill://live/"));
        assert!(dir_policy.allows_resource("skill://live/SKILL.md"));
        assert!(!dir_policy.allows_resource("skill://lively/SKILL.md"));
        assert!(dir_policy.allows_resource("skill://live/refs"));
        assert!(!dir_policy.allows_resource("skill://live/refs/"));
        assert!(!dir_policy.allows_resource("skill://live/refs/today"));
        assert!(dir_policy.allows_resource_under("skill://live"));
        assert!(dir_policy.allows_resource_under("skill://live/refs"));
        assert!(!dir_policy.allows_resource_under("skill://live/refs/child"));

        for (bad_args, expected) in [
            (
                vec!["https://example.com/mcp", "/mount", "--allow-tool", ""],
                "--allow-tool requires a non-empty value",
            ),
            (
                vec![
                    "https://example.com/mcp",
                    "/mount",
                    "--max-tool-calls",
                    "=2",
                ],
                "invalid --max-tool-calls tool name",
            ),
            (
                vec![
                    "https://example.com/mcp",
                    "/mount",
                    "--max-tool-calls",
                    "do_stuff=bad",
                ],
                "invalid --max-tool-calls count",
            ),
            (
                vec![
                    "https://example.com/mcp",
                    "/mount",
                    "--max-tool-calls",
                    "3",
                    "--max-tool-calls",
                    "4",
                ],
                "duplicate default --max-tool-calls",
            ),
            (
                vec![
                    "https://example.com/mcp",
                    "/mount",
                    "--max-tool-calls",
                    "do_stuff=1",
                    "--max-tool-calls",
                    "do_stuff=2",
                ],
                "duplicate --max-tool-calls for do_stuff",
            ),
        ] {
            let bad: Vec<_> = bad_args.into_iter().map(OsString::from).collect();
            let err = format!("{:#}", parse_mount(&bad).err().unwrap());
            assert!(err.contains(expected), "{err}");
        }
    }
}
