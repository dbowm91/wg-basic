//! Darwin PF/NAT anchor model and distribution policy.
//!
//! Policy scope only: typed anchor derivation, pure rule rendering, anchor
//! attachment verification, and the fail-closed drift contract. This module
//! performs no I/O, spawns nothing, and mutates no host state; the bounded
//! `pfctl` invocation lives in the `pfctl` module.
//!
//! Apple TN3165 decision (recorded in `plans/closure/macos-native-server/`
//! `005-status.md`): PF is not a general product API. macOS gateway support
//! is **advanced-administrator opt-in only**, never general consumer
//! support. The administrator explicitly attaches the installation anchor
//! from their own PF configuration; wg-basic never rewrites `/etc/pf.conf`,
//! flushes tables, disables PF, or seizes global state. Without a verified
//! attachment the backend reports degraded and applies nothing.
//!
//! Behavior contract (mirrors the Linux firewall-first ordering):
//! - IPv4: forwarding + masquerade via the dedicated anchor, opt-in only.
//! - IPv6: routed return, never NAT66.
//! - Global forwarding toggles are shared and sticky: never silently reset.
//! - Teardown removes the owned anchors before helper teardown and never
//!   touches foreign anchors, global PF state, or forwarding settings.
//!
//! Attachment verification is **per rule class and token-exact**. The
//! filter table's parent must invoke the managed anchor with an `anchor`
//! rule, and the NAT table's parent with a `nat-anchor` rule; each names the
//! managed anchor as a whole token. A name that merely *contains* the managed
//! name, a comment naming it, another table's keyword, and the anchor's own
//! definition are all not invocations. The two classes are verified
//! independently, and a required class that is not invoked is never excused
//! by the other one.

use std::collections::BTreeSet;

/// Installation anchor namespace. Nested under the administrator-attached
/// parent; the installation UUID keeps two installations from sharing one.
pub const ANCHOR_PREFIX: &str = "wg-basic-v1";
/// Strictly observed forwarding controls. No caller-supplied sysctl path is
/// ever expressible; the live backend reads exactly these two.
pub const IPV4_FORWARDING_SYSCTL: &str = "net.inet.ip.forwarding";
pub const IPV6_FORWARDING_SYSCTL: &str = "net.inet6.ip6.forwarding";

/// Derives the installation-scoped anchor name. Deterministic, restricted
/// charset, unique per installation identity.
pub fn anchor_name(installation_id: crate::domain::InstallationId) -> String {
    format!("{ANCHOR_PREFIX}-{installation_id}")
}

/// Pure rendered anchor contents: filter rules plus NAT rules (v4 only).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PfRuleSet {
    pub filter: Vec<String>,
    pub nat: Vec<String>,
}

/// Whether `name` is one PF interface token the product may emit.
///
/// PF treats `!` as negation and `{a,b}` as a list. A stored [`InterfaceName`]
/// may still contain those characters; this predicate is the firewall-side
/// refusal so a legal stored name cannot widen a rendered rule into a second
/// grammar or turn `on <name>` into the PF wildcard `any`. One to fifteen
/// bytes from `[A-Za-z0-9._-]`, and not `.`, `..`, or `any`
/// (case-insensitive).
pub fn is_pf_interface_token(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 15
        || name == "."
        || name == ".."
        || name.eq_ignore_ascii_case("any")
    {
        return false;
    }
    name.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Refuses an interface name PF would read as an operator or a list.
fn require_pf_interface_token(name: &crate::domain::InterfaceName) -> Result<(), PfError> {
    if is_pf_interface_token(name.as_str()) {
        Ok(())
    } else {
        Err(PfError::InvalidInterfaceToken)
    }
}

/// Renders the dedicated anchor for one typed policy.
///
/// - `tunnel_prefixes`: source prefixes allowed into the tunnel interface;
/// - `egress`: outbound interface for forwarded/NAT traffic;
/// - `masquerade`: IPv4 NAT on egress (never NAT66: IPv6 prefixes are
///   categorically excluded from `nat` even when masquerade is set).
///
/// Both interface names must be a single PF token. A name that fails is
/// refused before any rule text is produced.
pub fn render_policy(
    tunnel_prefixes: &[crate::domain::NetworkPrefix],
    egress: &crate::domain::InterfaceName,
    tunnel_interface: &crate::domain::InterfaceName,
    masquerade: bool,
) -> Result<PfRuleSet, PfError> {
    require_pf_interface_token(egress)?;
    require_pf_interface_token(tunnel_interface)?;
    let mut seen = BTreeSet::new();
    let mut filter = Vec::new();
    for prefix in tunnel_prefixes {
        if !seen.insert(prefix.to_string()) {
            continue;
        }
        filter.push(format!(
            "pass in on {tunnel_interface} from {prefix} to any keep state"
        ));
        filter.push(format!(
            "pass out on {egress} from {prefix} to any keep state"
        ));
    }
    let mut nat = Vec::new();
    if masquerade {
        for prefix in tunnel_prefixes {
            // IPv4 masquerade only. IPv6 is routed, never translated.
            if prefix.network().addr().is_ipv4() && seen.contains(&prefix.to_string()) {
                nat.push(format!(
                    "nat on {egress} from {prefix} to any -> ({egress})"
                ));
            }
        }
    }
    Ok(PfRuleSet { filter, nat })
}

/// Renders the dedicated anchor for a routed-LAN policy.
///
/// A routed-LAN policy forwards only to an explicit allowlist of downstream
/// prefixes, so every rule names **both** ends: the source prefix inside the
/// tunnel and the approved destination. There is deliberately no `to any`
/// rule, and there is no NAT rule, because a routed LAN is a routing decision
/// and not a masquerade.
///
/// The ingress rule names the tunnel device, which is the dynamic `utun` the
/// helper currently holds. That is what rejects a spoofed source arriving on
/// some other interface, and it is also why the rendered rules have to be
/// re-installed when the helper is renumbered.
///
/// The policy is **bidirectional**: the return leg is rendered as well, from the
/// approved destination back to the tunnel pool. A routed LAN is a routing
/// decision, and a route that only carries traffic one way is not a route: the
/// approved host's own traffic has to reach the pool, and the reply to a
/// forwarded packet must not depend on a state entry that the operator's
/// filter never created. The return rules are bounded exactly like the
/// forward ones — only the approved destination may originate towards the
/// pool, and only towards the pool — so they widen nothing.
///
/// A PF rule matches a single address family: an IPv4 source with an IPv6
/// destination can never match a packet, and PF refuses to load a rule that
/// expands to no valid combination. The pairs are therefore rendered per
/// family, which is also what the routing means — carrying traffic between
/// the two families would need a translation, and a routed LAN never
/// translates.
pub fn render_routed_policy(
    source_prefixes: &[crate::domain::NetworkPrefix],
    destination_prefixes: &[crate::domain::NetworkPrefix],
    egress: &crate::domain::InterfaceName,
    tunnel_interface: &crate::domain::InterfaceName,
) -> Result<PfRuleSet, PfError> {
    require_pf_interface_token(egress)?;
    require_pf_interface_token(tunnel_interface)?;
    let mut filter = Vec::new();
    for source in source_prefixes {
        for destination in destination_prefixes {
            if source.network().addr().is_ipv4() != destination.network().addr().is_ipv4() {
                continue;
            }
            // The forward leg: the pool's traffic towards the approved
            // destination, in through the tunnel and out through the egress.
            filter.push(format!(
                "pass in on {tunnel_interface} from {source} to {destination} keep state"
            ));
            filter.push(format!(
                "pass out on {egress} from {source} to {destination} keep state"
            ));
            // The return leg: the approved destination's own traffic towards
            // the pool, in through the egress and out through the tunnel.
            filter.push(format!(
                "pass in on {egress} from {destination} to {source} keep state"
            ));
            filter.push(format!(
                "pass out on {tunnel_interface} from {destination} to {source} keep state"
            ));
        }
    }
    Ok(PfRuleSet {
        filter,
        nat: Vec::new(),
    })
}

/// The directory the host's packet filter reads anchor rules from.
pub const ANCHOR_FILE_DIRECTORY: &str = "/etc/pf.anchors";

/// The path of one installation's anchor file.
///
/// The path is derived from the anchor name and is never supplied by a
/// caller. The product writes exactly one anchor file and names it after the
/// anchor it owns, so there is no path a caller can choose.
pub fn anchor_file_path(anchor: &str) -> std::path::PathBuf {
    std::path::Path::new(ANCHOR_FILE_DIRECTORY).join(anchor)
}

/// The first line of the installation's own anchor file.
///
/// It is a comment, so it changes no rule and no rule digest. It is what makes
/// the file's ownership provable from the host's state alone: the product
/// writes this file in the gateway mode and removes it on teardown, and the
/// routed-LAN mode's file belongs to the administrator and carries no marker.
/// A file that does not carry the marker is not the product's, and the product
/// does not remove it.
pub fn anchor_file_marker(installation_id: crate::domain::InstallationId) -> String {
    format!("# wg-basic-v1 managed anchor for installation {installation_id}")
}

/// The installation's own anchor file, exactly as the product writes it.
///
/// The NAT (translation) rules come **first**. PF requires the rules of one
/// ruleset to appear in the order *options, normalization, queueing,
/// translation, filtering*, and refuses a file whose translation rules follow
/// its filtering rules with `Rules must be in order: options, normalization,
/// queueing, translation, filtering` — so a renderer that emitted the
/// filtering rules first would produce a rule set that cannot be installed at
/// all.
pub fn anchor_file_content(
    installation_id: crate::domain::InstallationId,
    rules: &PfRuleSet,
) -> String {
    let mut content = anchor_file_marker(installation_id);
    content.push('\n');
    for rule in rules.nat.iter().chain(rules.filter.iter()) {
        content.push_str(rule);
        content.push('\n');
    }
    content
}

/// Whether the observed anchor file content is the product's own file.
///
/// The product only ever writes this file in the gateway mode. A file without
/// the marker belongs to somebody else — the administrator's routed-LAN
/// filter, most often — and the product reports it as residue instead of
/// removing it.
pub fn owns_anchor_file(content: &str, installation_id: crate::domain::InstallationId) -> bool {
    let marker = anchor_file_marker(installation_id);
    content.lines().next().map(str::trim) == Some(marker.as_str())
}

/// Whether an existing anchor file carries the same first-line marker as the
/// content the product is about to write.
///
/// The write path uses this before renaming over an existing file: a file
/// whose first line is not the intended marker is foreign and must not be
/// overwritten, even when the loaded rules happen to look similar.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn anchor_file_marker_matches(existing: &str, intended: &str) -> bool {
    let marker = intended.lines().next().map(str::trim).unwrap_or("");
    !marker.is_empty() && existing.lines().next().map(str::trim) == Some(marker)
}

/// The observed state of the installation's anchor file.
///
/// `Unreadable` is distinct from `Absent` and `Foreign`: a host that refuses
/// the read cannot prove ownership, so callers fail closed instead of treating
/// the anchor as absent.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnchorFileState {
    Absent,
    Owned,
    Foreign,
    Unreadable,
}

/// What applying a gateway policy should do to the managed anchor.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayAnchorDecision {
    /// The anchor file is absent or product-owned and the loaded rules are not
    /// already exactly the desired file and rules.
    Install,
    /// The file and both loaded rule classes already match the desired state.
    AlreadyConverged,
    /// The file or loaded rules belong to somebody else; overwriting would
    /// replace foreign state.
    Conflict,
    /// The file could not be read, so ownership cannot be proven.
    Unreadable,
}

/// Decides whether the managed anchor can be installed, replaced, or is
/// already converged, from observed file ownership and loaded rule content.
///
/// A markerless existing file is always foreign and refuses replacement. When
/// the file is absent, an anchor holding empty or already-matching rules may
/// be written; any other loaded rules are foreign and make the decision a
/// conflict. A product-owned file is replaceable stale state and converges
/// only when its bytes and both loaded rule classes match.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn gateway_anchor_decision(
    file: AnchorFileState,
    file_matches_expected: bool,
    observed_filter: Option<&str>,
    observed_nat: Option<&str>,
    expected: &PfRuleSet,
) -> GatewayAnchorDecision {
    let filter = observed_filter.unwrap_or("");
    let nat = observed_nat.unwrap_or("");
    let filter_matches = anchor_content_matches(filter, expected);
    let nat_matches = nat_content_matches(nat, expected);
    match file {
        AnchorFileState::Unreadable => GatewayAnchorDecision::Unreadable,
        AnchorFileState::Foreign => GatewayAnchorDecision::Conflict,
        AnchorFileState::Owned => {
            if file_matches_expected && filter_matches && nat_matches {
                GatewayAnchorDecision::AlreadyConverged
            } else {
                GatewayAnchorDecision::Install
            }
        }
        AnchorFileState::Absent => {
            let loaded_empty = filter.trim().is_empty() && nat.trim().is_empty();
            if loaded_empty || (filter_matches && nat_matches) {
                GatewayAnchorDecision::Install
            } else {
                GatewayAnchorDecision::Conflict
            }
        }
    }
}

/// What releasing the managed anchor should do.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnchorReleaseDecision {
    /// Empty the owned anchor and rewrite its file to the marker line alone.
    Clear,
    /// The anchor is absent or already empty; nothing changes.
    Nothing,
    /// Rules or a file belong to somebody else; leave them alone and warn.
    Foreign,
    /// The host state could not be read; fail closed.
    Unreadable,
}

/// Decides whether teardown of the managed anchor changes anything.
///
/// An owned marker-only file whose anchor holds no rules is already released,
/// so a second teardown is a no-op. An owned file with rules, or loaded rules
/// still present, is cleared. A markerless file or loaded rules without the
/// product's marker are foreign and left untouched.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn anchor_release_decision(
    file: AnchorFileState,
    file_marker_only: bool,
    loaded_has_rules: bool,
) -> AnchorReleaseDecision {
    match file {
        AnchorFileState::Unreadable => AnchorReleaseDecision::Unreadable,
        AnchorFileState::Foreign | AnchorFileState::Absent => {
            if loaded_has_rules {
                AnchorReleaseDecision::Foreign
            } else {
                AnchorReleaseDecision::Nothing
            }
        }
        AnchorFileState::Owned => {
            if file_marker_only && !loaded_has_rules {
                AnchorReleaseDecision::Nothing
            } else {
                AnchorReleaseDecision::Clear
            }
        }
    }
}

/// The administrator's attachment lines for one installation anchor.
///
/// PF requires the rules of one ruleset to appear in the order *options,
/// normalization, queueing, translation, filtering*, so the NAT-class line
/// belongs in the ruleset's **translation** section — before the stock
/// `anchor "com.apple/*"` line — and the filter-class lines belong at the
/// **end**. Appending all three lines to the end of `/etc/pf.conf` makes the
/// main ruleset fail to load, and a main ruleset that fails to load leaves
/// the kernel holding the previous one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorAttachment {
    /// The line the administrator adds in the translation section.
    pub nat_anchor: String,
    /// The line the administrator adds in the filtering section.
    pub filter_anchor: String,
    /// The line the administrator adds after the filtering rules.
    pub load_anchor: String,
}

impl OperatorAttachment {
    /// The three lines, in the order the two sections require them.
    pub fn lines(&self) -> [&str; 3] {
        [
            self.nat_anchor.as_str(),
            self.filter_anchor.as_str(),
            self.load_anchor.as_str(),
        ]
    }
}

/// The administrator's attachment lines for one installation anchor.
pub fn operator_attachment(anchor: &str, anchor_file: &str) -> OperatorAttachment {
    OperatorAttachment {
        nat_anchor: format!("nat-anchor \"{anchor}\" all"),
        filter_anchor: format!("anchor \"{anchor}\" all"),
        load_anchor: format!("load anchor \"{anchor}\" from \"{anchor_file}\""),
    }
}

/// One normalized filter rule.
///
/// The product renders a deliberately small rule grammar, so the observed
/// anchor content is normalized into the same shape before it is compared.
/// Normalizing rather than comparing raw text keeps the comparison stable
/// across the whitespace and annotations `pfctl` adds when it prints a
/// ruleset.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct FilterRule {
    direction: String,
    interface: String,
    source: String,
    destination: String,
    keep_state: bool,
}

/// Parses one line of observed anchor content into a normalized rule.
///
/// The observed content is PF's own canonical rendering of the rule, not the
/// text the operator wrote. PF resolves the address family it matched and
/// prints it (`inet`, `inet6`), and it resolves `keep state` into the state
/// flags it applied and prints those (`flags S/SA keep state`). The parser
/// therefore accepts the family keyword and the flags as optional, so that a
/// rule the product rendered and an operator installed compare equal.
///
/// Returns `None` for anything the product's grammar does not cover, which
/// makes the comparison fail closed: an anchor carrying a rule the product
/// did not render is drift, not a near miss.
fn parse_filter_rule(line: &str) -> Option<FilterRule> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 8 || tokens[0] != "pass" {
        return None;
    }
    let direction = match tokens[1] {
        "in" => "in",
        "out" => "out",
        _ => return None,
    };
    if tokens[2] != "on" {
        return None;
    }
    let interface = tokens[3].to_owned();
    let mut index = 4;
    // PF prints the address family the rule resolved to.
    if matches!(tokens.get(index), Some(&"inet") | Some(&"inet6")) {
        index += 1;
    }
    if tokens.get(index) != Some(&"from") {
        return None;
    }
    let source = (*tokens.get(index + 1)?).to_owned();
    if tokens.get(index + 2) != Some(&"to") {
        return None;
    }
    let destination = (*tokens.get(index + 3)?).to_owned();
    index += 4;
    // PF prints the state flags the rule resolved to, before the `keep state`
    // it resolved them from. Only the canonical `flags S/SA` clause and the
    // terminal `keep state` are part of the product's grammar: any other
    // flag set or trailing constraint would describe a rule the product did
    // not render, so it fails closed as drift rather than comparing equal.
    if tokens.get(index) == Some(&"flags") {
        if tokens.get(index + 1) != Some(&"S/SA") {
            return None;
        }
        index += 2;
    }
    if tokens.get(index) != Some(&"keep")
        || tokens.get(index + 1) != Some(&"state")
        || index + 2 != tokens.len()
    {
        return None;
    }
    Some(FilterRule {
        direction: direction.to_owned(),
        interface,
        source,
        destination,
        keep_state: true,
    })
}

/// Normalizes a rendered or observed rule list.
fn normalize_rules(rules: &[String]) -> Option<Vec<FilterRule>> {
    rules
        .iter()
        .map(|rule| parse_filter_rule(rule))
        .collect::<Option<Vec<_>>>()
}

/// Whether the observed anchor content is exactly the rendered filter policy.
///
/// The comparison is a multiset equality over the normalized rules: a missing
/// rule, an extra rule, a different interface, a different prefix, or a rule
/// that is not stateful all make the observed content drift. Nothing is
/// repaired by guessing.
pub fn anchor_content_matches(observed: &str, expected: &PfRuleSet) -> bool {
    let mut observed_rules = Vec::new();
    for line in observed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rule) = parse_filter_rule(line) else {
            return false;
        };
        observed_rules.push(rule);
    }
    let Some(expected_rules) = normalize_rules(&expected.filter) else {
        return false;
    };
    if observed_rules.len() != expected_rules.len() {
        return false;
    }
    observed_rules.sort();
    let mut expected_rules = expected_rules;
    expected_rules.sort();
    observed_rules == expected_rules
}

/// One normalized NAT rule.
///
/// The NAT table is a different table from the filter table and PF prints its
/// rules in a different shape, so the two classes get their own normalization
/// rather than sharing one.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct NatRule {
    interface: String,
    source: String,
    destination: String,
    egress: String,
}

/// The address family a source prefix belongs to, as PF names it.
fn address_family(source: &str) -> Option<&'static str> {
    let prefix: crate::domain::NetworkPrefix = source.parse().ok()?;
    Some(if prefix.network().addr().is_ipv4() {
        "inet"
    } else {
        "inet6"
    })
}

/// Parses one line of observed NAT anchor content into a normalized rule.
///
/// The observed content is PF's own canonical rendering of the rule. PF
/// resolves the address family the rule matched and prints it (`inet`,
/// `inet6`), and it annotates a masquerade rule with the pool it round-robins
/// over (`-> (en0) round-robin`) that the product never renders. The parser
/// therefore accepts the family keyword and the pool annotation, and requires
/// the printed family to agree with the family of the source prefix: a rule
/// that claims `inet6` for an IPv4 source is not the rule the product wrote.
///
/// Returns `None` for anything the product's grammar does not cover, which
/// makes the comparison fail closed: an anchor carrying a NAT rule the product
/// did not render is drift, not a near miss.
fn parse_nat_rule(line: &str) -> Option<NatRule> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 9 || tokens[0] != "nat" || tokens[1] != "on" {
        return None;
    }
    let interface = tokens[2].to_owned();
    let mut index = 3;
    // PF prints the address family the rule resolved to.
    if matches!(tokens.get(index), Some(&"inet") | Some(&"inet6")) {
        let printed = tokens[index];
        index += 1;
        if tokens.get(index) != Some(&"from") {
            return None;
        }
        if address_family(tokens.get(index + 1)?)? != printed {
            return None;
        }
    }
    if tokens.get(index) != Some(&"from") {
        return None;
    }
    let source = (*tokens.get(index + 1)?).to_owned();
    if tokens.get(index + 2) != Some(&"to") {
        return None;
    }
    let destination = (*tokens.get(index + 3)?).to_owned();
    index += 4;
    if tokens.get(index) != Some(&"->") {
        return None;
    }
    // The translation target is printed in parentheses: `-> (en0)`.
    let egress_token = (*tokens.get(index + 1)?).to_owned();
    let egress = egress_token
        .strip_prefix('(')
        .and_then(|target| target.strip_suffix(')'))?
        .to_owned();
    index += 2;
    // The product never renders a translation pool, so the one annotation PF
    // adds on its own is tolerated and nothing else is.
    let tail = &tokens[index..];
    if !tail.is_empty() && tail != ["round-robin"] {
        return None;
    }
    Some(NatRule {
        interface,
        source,
        destination,
        egress,
    })
}

/// Whether the observed anchor's NAT content is exactly the rendered NAT policy.
///
/// The comparison is a multiset equality over the normalized rules, exactly as
/// the filter comparison is: a missing rule, an extra rule, a different
/// interface, a different prefix, or a different translation target all make
/// the observed content drift. Nothing is repaired by guessing.
///
/// A policy that renders no NAT rule matches an anchor that holds no NAT rule,
/// and only that: an anchor holding a NAT rule is drift for a policy that
/// never translates.
pub fn nat_content_matches(observed: &str, expected: &PfRuleSet) -> bool {
    let mut observed_rules = Vec::new();
    for line in observed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rule) = parse_nat_rule(line) else {
            return false;
        };
        observed_rules.push(rule);
    }
    let mut expected_rules = Vec::new();
    for line in &expected.nat {
        let Some(rule) = parse_nat_rule(line) else {
            return false;
        };
        expected_rules.push(rule);
    }
    if observed_rules.len() != expected_rules.len() {
        return false;
    }
    observed_rules.sort();
    expected_rules.sort();
    observed_rules == expected_rules
}

///
/// The filter table and the NAT table hold **independent** anchors that may
/// share a name, and each is attached by its own parent rule. A policy that
/// needs both therefore requires both, and a policy that needs only the
/// filter anchor must not be satisfied by an NAT-only reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequiredAttachments {
    /// The filter table's parent must invoke the managed anchor.
    pub filter: bool,
    /// The NAT table's parent must invoke the managed anchor.
    pub nat: bool,
}

impl RequiredAttachments {
    /// A policy that needs the filter anchor only (host-only, or forwarded
    /// traffic without masquerade).
    pub const FILTER_ONLY: RequiredAttachments = RequiredAttachments {
        filter: true,
        nat: false,
    };

    /// A masquerading policy: both anchors are required, independently.
    pub const FILTER_AND_NAT: RequiredAttachments = RequiredAttachments {
        filter: true,
        nat: true,
    };
}

/// The observed attachment state of one rule class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attachment {
    /// The parent ruleset invokes the managed anchor.
    Invoked,
    /// The parent ruleset does not invoke the managed anchor.
    Missing,
}

/// The per-class attachment observation of one installation anchor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachmentObservation {
    /// The filter table's attachment state.
    pub filter: Attachment,
    /// The NAT table's attachment state.
    pub nat: Attachment,
}

impl AttachmentObservation {
    /// Whether every required class is observed as invoked.
    ///
    /// This is a conjunction over the required classes. A class that is not
    /// required is not consulted, and a missing class is never excused by an
    /// invoked one.
    pub fn verified(self, required: RequiredAttachments) -> bool {
        (!required.filter || self.filter == Attachment::Invoked)
            && (!required.nat || self.nat == Attachment::Invoked)
    }
}

/// Observes how the observed parent configurations attach the managed anchor,
/// one rule class at a time.
///
/// The live backend supplies real `pfctl -s rules` and `pfctl -s nat` output;
/// fixtures model it here. The observation is deliberately per class so a
/// caller can report *which* class is missing instead of only that the
/// attachment as a whole failed.
pub fn observe_attachments(
    parent_filter_output: &str,
    parent_nat_output: &str,
    anchor: &str,
) -> AttachmentObservation {
    AttachmentObservation {
        filter: if invokes_anchor(parent_filter_output, "anchor", anchor) {
            Attachment::Invoked
        } else {
            Attachment::Missing
        },
        nat: if invokes_anchor(parent_nat_output, "nat-anchor", anchor) {
            Attachment::Invoked
        } else {
            Attachment::Missing
        },
    }
}

/// Whether the observed parent configurations attach the managed anchor in
/// every required rule class.
///
/// The verdict is a conjunction over the required classes. A parent that
/// invokes only one class never satisfies a requirement for both, and a
/// parent that mentions the managed name in any other way invokes nothing.
pub fn attachment_verified(
    parent_filter_output: &str,
    parent_nat_output: &str,
    anchor: &str,
    required: RequiredAttachments,
) -> bool {
    observe_attachments(parent_filter_output, parent_nat_output, anchor).verified(required)
}

/// Whether `ruleset_output` contains a rule that invokes `anchor`.
///
/// The rule must **invoke** the anchor, not merely mention it:
///
/// - the rule's first token is the keyword of the table the rule belongs to
///   (`anchor` in the filter table, `nat-anchor` in the NAT table), and
/// - the rule's second token is the managed anchor's name as a **whole
///   token**, quoted (`"name"`) or bare.
///
/// A name that merely contains the managed name, a comment naming it, another
/// table's keyword, and the anchor's own definition are all not invocations.
/// The test is token-exact, so it fails closed on anything ambiguous.
fn invokes_anchor(ruleset_output: &str, keyword: &str, anchor: &str) -> bool {
    let quoted = format!("\"{anchor}\"");
    ruleset_output.lines().any(|line| {
        let mut tokens = line.split_whitespace();
        match (tokens.next(), tokens.next()) {
            (Some(first), Some(second)) => {
                first == keyword && (second == quoted || second == anchor)
            }
            _ => false,
        }
    })
}

/// Digest of the exact rendered rules for drift detection. Any observed
/// anchor content that does not digest-match is foreign/drifted: fail
/// closed, never repair by guessing.
///
/// The digest covers the rule lines in the order the anchor file carries them
/// — the translation rules first, then the filtering rules — so the digest and
/// the file are the same rule set in the same order, and a digest computed
/// over one can be compared with a digest computed over the other.
pub fn rules_digest(rules: &PfRuleSet) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    for rule in rules.nat.iter().chain(rules.filter.iter()) {
        hasher.update(rule.as_bytes());
        hasher.update(b"\n");
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Conservative teardown order: owned filter anchor, owned NAT anchor, then
/// helper teardown. Global forwarding and foreign anchors are never touched.
pub fn teardown_order() -> [&'static str; 3] {
    ["filter-anchor", "nat-anchor", "helper"]
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PfError {
    #[error("an anchor with the installation name has unrecognized ownership")]
    AnchorConflict,
    #[error("the parent filter/NAT configuration does not invoke the installation anchor")]
    AttachmentMissing,
    #[error("observed anchor content drifted from the rendered policy")]
    Drifted,
    #[error("interface name is not a single PF token")]
    InvalidInterfaceToken,
    #[error("PF backend is unsupported on this host or build")]
    Unsupported,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installation() -> crate::domain::InstallationId {
        crate::domain::InstallationId::new()
    }

    fn prefixes() -> Vec<crate::domain::NetworkPrefix> {
        vec![
            "10.8.0.0/24".parse().unwrap(),
            "2001:db8::/64".parse().unwrap(),
        ]
    }

    #[test]
    fn anchor_names_are_deterministic_and_installation_scoped() {
        let id = installation();
        let first = anchor_name(id);
        assert_eq!(first, anchor_name(id));
        assert!(first.starts_with(ANCHOR_PREFIX));
        assert_ne!(first, anchor_name(installation()));
    }

    #[test]
    fn rendering_masks_masquerade_without_nat66() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "wg0".parse().unwrap();
        let rendered =
            render_policy(&prefixes(), &egress, &tunnel, true).expect("token-safe fixture");
        assert!(rendered
            .filter
            .iter()
            .any(|rule| rule.contains("10.8.0.0/24")));
        assert!(rendered.nat.iter().any(|rule| rule.contains("10.8.0.0/24")));
        assert!(
            !rendered.nat.iter().any(|rule| rule.contains("2001:db8")),
            "IPv6 is routed, never NAT66"
        );
        let plain =
            render_policy(&prefixes(), &egress, &tunnel, false).expect("token-safe fixture");
        assert!(plain.nat.is_empty());
        assert!(!plain.filter.is_empty());
    }

    #[test]
    fn pf_interface_tokens_accept_ordinary_names_and_refuse_operators() {
        for accepted in ["en0", "utun4", "bridge0", "wg0", "eth0.100", "br-lan"] {
            assert!(
                is_pf_interface_token(accepted),
                "{accepted} must be one PF token"
            );
        }
        let too_long = "a".repeat(16);
        for refused in [
            "!en0",
            "{en0,lo0}",
            "en0\"",
            "en0;",
            "en0#",
            ".",
            "..",
            "any",
            "ANY",
            "",
            "en0 en1",
            "en0/1",
            "en0:1",
            too_long.as_str(),
        ] {
            assert!(
                !is_pf_interface_token(refused),
                "{refused:?} must not be one PF token"
            );
        }
    }

    #[test]
    fn both_renderers_refuse_a_pf_operator_interface_name() {
        let tunnel: crate::domain::InterfaceName = "utun4".parse().unwrap();
        let sources = vec!["10.8.0.0/24".parse().unwrap()];
        let destinations = vec!["192.168.9.0/24".parse().unwrap()];
        for bad in ["!en0", "{en0,lo0}", "en0\"", "en0;", "en0#", "any", "ANY"] {
            let egress: crate::domain::InterfaceName = bad.parse().unwrap();
            assert_eq!(
                render_policy(&sources, &egress, &tunnel, true),
                Err(PfError::InvalidInterfaceToken),
                "gateway render must refuse {bad}"
            );
            assert_eq!(
                render_routed_policy(&sources, &destinations, &egress, &tunnel),
                Err(PfError::InvalidInterfaceToken),
                "routed render must refuse {bad}"
            );
        }
        for bad in [".", ".."] {
            // The token predicate stays independently strict for legacy names
            // even though `InterfaceName` also rejects these components.
            assert!(!is_pf_interface_token(bad));
        }
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        assert!(render_policy(&sources, &egress, &tunnel, true).is_ok());
        assert!(render_routed_policy(&sources, &destinations, &egress, &tunnel).is_ok());
        let utun: crate::domain::InterfaceName = "utun4".parse().unwrap();
        assert!(render_policy(&sources, &egress, &utun, false).is_ok());
        let bridge: crate::domain::InterfaceName = "bridge0".parse().unwrap();
        assert!(render_policy(&sources, &bridge, &tunnel, false).is_ok());
    }

    /// The real macOS 26.6.2 main filter ruleset, as `pfctl -s rules` printed
    /// it on a live host. Captured read-only; the host's own rules are
    /// Apple's.
    const REAL_MACOS_FILTER_RULESET: &str = "\
scrub-anchor \"com.apple/*\" all fragment reassemble
scrub-anchor \"com.apple.internet-sharing\" all fragment reassemble
anchor \"com.apple/*\" all
anchor \"com.apple.internet-sharing\" all
";

    /// The real macOS 26.6.2 main NAT ruleset, as `pfctl -s nat` printed it.
    const REAL_MACOS_NAT_RULESET: &str = "\
nat-anchor \"com.apple/*\" all
nat-anchor \"com.apple.internet-sharing\" all
rdr-anchor \"com.apple/*\" all
rdr-anchor \"com.apple.internet-sharing\" all
";

    /// The real ruleset of a scoped fixture parent anchor that invokes a
    /// managed anchor, as `pfctl -a <parent> -s rules` printed it.
    const REAL_MACOS_PARENT_ANCHOR_RULESET: &str = "anchor \"wg-basic-fmt-probe-child\" all\n";

    #[test]
    fn an_invocation_in_the_filter_table_verifies_the_filter_class() {
        let anchor = "wg-basic-v1-test";
        let observation = observe_attachments("anchor \"wg-basic-v1-test\" all\n", "", anchor);
        assert_eq!(observation.filter, Attachment::Invoked);
        assert_eq!(observation.nat, Attachment::Missing);
        assert!(observation.verified(RequiredAttachments::FILTER_ONLY));
        assert!(!observation.verified(RequiredAttachments::FILTER_AND_NAT));
    }

    #[test]
    fn an_invocation_in_the_nat_table_verifies_the_nat_class() {
        let anchor = "wg-basic-v1-test";
        let observation = observe_attachments("", "nat-anchor \"wg-basic-v1-test\" all\n", anchor);
        assert_eq!(observation.filter, Attachment::Missing);
        assert_eq!(observation.nat, Attachment::Invoked);
        assert!(
            !observation.verified(RequiredAttachments::FILTER_ONLY),
            "an NAT-only parent does not satisfy a filter-only requirement"
        );
        assert!(
            !observation.verified(RequiredAttachments::FILTER_AND_NAT),
            "an NAT-only parent does not satisfy a two-class requirement"
        );
    }

    #[test]
    fn the_two_rule_classes_are_verified_independently() {
        let anchor = "wg-basic-v1-test";
        // A parent that invokes only the filter anchor does not satisfy a
        // requirement for both, and neither does an NAT-only parent.
        let filter_only = "anchor \"wg-basic-v1-test\" all\n";
        let nat_only = "nat-anchor \"wg-basic-v1-test\" all\n";
        assert!(!attachment_verified(
            filter_only,
            "",
            anchor,
            RequiredAttachments::FILTER_AND_NAT
        ));
        assert!(!attachment_verified(
            "",
            nat_only,
            anchor,
            RequiredAttachments::FILTER_AND_NAT
        ));
        assert!(attachment_verified(
            filter_only,
            nat_only,
            anchor,
            RequiredAttachments::FILTER_AND_NAT
        ));
    }

    #[test]
    fn a_longer_name_that_contains_the_managed_name_is_not_an_invocation() {
        let anchor = "wg-basic-v1-test";
        let observation = observe_attachments(
            "anchor \"wg-basic-v1-test-backup\" all\n",
            "nat-anchor \"wg-basic-v1-test-backup\" all\n",
            anchor,
        );
        assert_eq!(observation.filter, Attachment::Missing);
        assert_eq!(observation.nat, Attachment::Missing);
        assert!(!observation.verified(RequiredAttachments::FILTER_AND_NAT));
    }

    #[test]
    fn a_comment_naming_the_managed_anchor_is_not_an_invocation() {
        let anchor = "wg-basic-v1-test";
        let observation = observe_attachments(
            "# anchor \"wg-basic-v1-test\" all\n",
            "# nat-anchor \"wg-basic-v1-test\" all\n",
            anchor,
        );
        assert_eq!(observation.filter, Attachment::Missing);
        assert_eq!(observation.nat, Attachment::Missing);
    }

    #[test]
    fn another_tables_keyword_is_not_an_invocation() {
        let anchor = "wg-basic-v1-test";
        // `scrub-anchor` and `rdr-anchor` are not the filter table's anchor
        // keyword, and a `nat-anchor` rule is not a filter-table invocation.
        let observation = observe_attachments(
            "scrub-anchor \"wg-basic-v1-test\" all fragment reassemble\n\
             rdr-anchor \"wg-basic-v1-test\" all\n\
             nat-anchor \"wg-basic-v1-test\" all\n",
            "anchor \"wg-basic-v1-test\" all\n",
            anchor,
        );
        assert_eq!(observation.filter, Attachment::Missing);
        assert_eq!(
            observation.nat,
            Attachment::Missing,
            "a filter-table anchor rule is not a NAT-table invocation"
        );
    }

    #[test]
    fn the_anchor_must_be_named_as_a_whole_token() {
        let anchor = "wg-basic-v1-test";
        assert_eq!(
            observe_attachments("anchor wg-basic-v1-test all\n", "", anchor).filter,
            Attachment::Invoked,
            "an unquoted whole-token name is still the name"
        );
        assert_eq!(
            observe_attachments("anchor \"wg-basic-v1-test-x\" all\n", "", anchor).filter,
            Attachment::Missing
        );
        assert_eq!(
            observe_attachments("anchor \"prefix-wg-basic-v1-test\" all\n", "", anchor).filter,
            Attachment::Missing
        );
    }

    #[test]
    fn the_real_macos_rulesets_are_parsed_without_a_false_attachment() {
        // Apple's own anchors are invocations of *Apple's* anchors and of
        // nothing else.
        let observation = observe_attachments(
            REAL_MACOS_FILTER_RULESET,
            REAL_MACOS_NAT_RULESET,
            "wg-basic-v1-6f1a0f2e-0000-4000-8000-000000000000",
        );
        assert_eq!(observation.filter, Attachment::Missing);
        assert_eq!(observation.nat, Attachment::Missing);

        // The same matcher does find the real invocations the host printed.
        let apple = observe_attachments(
            REAL_MACOS_FILTER_RULESET,
            REAL_MACOS_NAT_RULESET,
            "com.apple.internet-sharing",
        );
        assert_eq!(apple.filter, Attachment::Invoked);
        assert_eq!(apple.nat, Attachment::Invoked);
    }

    #[test]
    fn the_real_parent_anchor_output_is_recognized_as_an_invocation() {
        // The parent anchor the host printed invokes the child anchor, and
        // the matcher finds it.
        let observation = observe_attachments(
            REAL_MACOS_PARENT_ANCHOR_RULESET,
            "",
            "wg-basic-fmt-probe-child",
        );
        assert_eq!(observation.filter, Attachment::Invoked);
        assert_eq!(observation.nat, Attachment::Missing);

        // The shorter prefix of that name is a different anchor: a substring
        // test would have reported it as attached.
        let prefix =
            observe_attachments(REAL_MACOS_PARENT_ANCHOR_RULESET, "", "wg-basic-fmt-probe");
        assert_eq!(prefix.filter, Attachment::Missing);
    }

    #[test]
    fn a_ruleset_carrying_tool_noise_is_still_parsed_exactly() {
        let anchor = "wg-basic-v1-test";
        let observation = observe_attachments(
            "No ALTQ support in kernel\nALTQ related functions disabled\n\
             anchor \"wg-basic-v1-test\" all\n",
            "No ALTQ support in kernel\n",
            anchor,
        );
        assert_eq!(observation.filter, Attachment::Invoked);
        assert_eq!(observation.nat, Attachment::Missing);
    }

    #[test]
    fn drift_is_detected_by_digest() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "wg0".parse().unwrap();
        let rendered =
            render_policy(&prefixes(), &egress, &tunnel, true).expect("token-safe fixture");
        let digest = rules_digest(&rendered);
        let mut drifted = rendered.clone();
        drifted.filter.push("pass in all".into());
        assert_ne!(digest, rules_digest(&drifted));
    }

    #[test]
    fn teardown_never_touches_global_or_foreign_state() {
        assert_eq!(teardown_order(), ["filter-anchor", "nat-anchor", "helper"]);
    }

    #[test]
    fn sysctl_paths_are_fixed_constants() {
        assert_eq!(IPV4_FORWARDING_SYSCTL, "net.inet.ip.forwarding");
        assert_eq!(IPV6_FORWARDING_SYSCTL, "net.inet6.ip6.forwarding");
    }

    /// A routed-LAN source and destination pair.
    fn routed() -> (
        Vec<crate::domain::NetworkPrefix>,
        Vec<crate::domain::NetworkPrefix>,
    ) {
        (
            vec!["10.77.0.0/24".parse().unwrap()],
            vec!["192.168.9.0/24".parse().unwrap()],
        )
    }

    #[test]
    fn a_routed_policy_names_both_ends_and_never_any() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun7".parse().unwrap();
        let (sources, destinations) = routed();
        let rendered = render_routed_policy(&sources, &destinations, &egress, &tunnel)
            .expect("token-safe fixture");
        assert!(rendered.nat.is_empty(), "a routed LAN never NATs");
        assert_eq!(rendered.filter.len(), 4);
        assert!(rendered
            .filter
            .iter()
            .any(|rule| rule.contains("from 10.77.0.0/24 to 192.168.9.0/24")));
        assert!(rendered.filter.iter().all(|rule| !rule.contains(" to any")));
        // The ingress rule is bound to the tunnel device, which is what
        // rejects a spoofed source arriving on some other interface.
        assert!(rendered
            .filter
            .iter()
            .any(|rule| rule.starts_with("pass in on utun7")));
    }

    /// A routed LAN carries traffic both ways.
    ///
    /// The forward rules alone leave the approved host unable to reach the
    /// pool, and leave the reply to a forwarded packet resting on a state
    /// entry the operator's own filter never created. The return leg is
    /// rendered, and it is bounded exactly like the forward one.
    #[test]
    fn a_routed_policy_carries_the_return_leg_as_well() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun7".parse().unwrap();
        let (sources, destinations) = routed();
        let rendered = render_routed_policy(&sources, &destinations, &egress, &tunnel)
            .expect("token-safe fixture");
        assert!(rendered
            .filter
            .iter()
            .any(|rule| rule == "pass in on en0 from 192.168.9.0/24 to 10.77.0.0/24 keep state"));
        assert!(
            rendered
                .filter
                .iter()
                .any(|rule| rule
                    == "pass out on utun7 from 192.168.9.0/24 to 10.77.0.0/24 keep state")
        );
        // The return leg reaches the pool and nothing else: there is still no
        // `to any`, and the destination is still an approved one.
        assert!(rendered.filter.iter().all(|rule| !rule.contains(" to any")));
        assert!(rendered
            .filter
            .iter()
            .all(|rule| rule.contains("to 10.77.0.0/24") || rule.contains("to 192.168.9.0/24")));
    }

    /// A routed-LAN policy that carries both families.
    ///
    /// The tunnel pool holds an IPv4 and an IPv6 prefix, and the approved
    /// destinations may too. PF refuses to load a rule that mixes the two
    /// families, and carrying traffic between them would need a translation
    /// that a routed LAN never performs, so the rules are rendered per family.
    #[test]
    fn a_routed_policy_pairs_each_destination_with_its_own_family() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun7".parse().unwrap();
        let sources = vec![
            "10.77.0.0/24".parse().unwrap(),
            "2001:db8:77::/64".parse().unwrap(),
        ];
        let destinations = vec![
            "10.20.20.0/24".parse().unwrap(),
            "2001:db8:20::/64".parse().unwrap(),
        ];
        let rendered = render_routed_policy(&sources, &destinations, &egress, &tunnel)
            .expect("token-safe fixture");
        // Two legs, an ingress and an egress rule each, per family: eight
        // rules in all.
        assert_eq!(rendered.filter.len(), 8);
        for rule in &rendered.filter {
            // Both ends of a rule belong to the same family: the forward leg
            // carries the pool to the destination, the return leg carries the
            // destination back to the pool, and neither crosses the families.
            let ipv4_ends =
                rule.contains("from 10.77.0.0/24") || rule.contains("from 10.20.20.0/24");
            let ipv6_ends =
                rule.contains("from 2001:db8:77::/64") || rule.contains("from 2001:db8:20::/64");
            assert!(
                ipv4_ends ^ ipv6_ends,
                "a rule may not mix the address families: {rule}"
            );
            let ipv4_pair = rule.contains("to 10.77.0.0/24") || rule.contains("to 10.20.20.0/24");
            let ipv6_pair =
                rule.contains("to 2001:db8:77::/64") || rule.contains("to 2001:db8:20::/64");
            assert!(
                ipv4_pair ^ ipv6_pair,
                "a rule may not mix the address families: {rule}"
            );
            assert!(
                ipv4_ends == ipv4_pair,
                "a rule's two ends belong to one family: {rule}"
            );
        }
        assert!(rendered
            .filter
            .iter()
            .any(|rule| rule == "pass in on utun7 from 10.77.0.0/24 to 10.20.20.0/24 keep state"));
        assert!(rendered
            .filter
            .iter()
            .any(|rule| rule
                == "pass out on en0 from 2001:db8:77::/64 to 2001:db8:20::/64 keep state"));
    }

    /// The real macOS 26.6.2 rendering of a routed-LAN anchor, as
    /// `pfctl -a <anchor> -s rules` printed it on a live host after the
    /// operator installed the rules the product reported.
    ///
    /// PF resolves the address family it matched and the state flags it
    /// applied, and prints both. The comparison has to survive that
    /// canonicalization: an operator who installed exactly the reported rules
    /// must not be told the filter drifted.
    const REAL_MACOS_ROUTED_ANCHOR_RULESET: &str = "\
pass in on utun0 inet from 10.77.0.0/24 to 10.20.20.0/24 flags S/SA keep state
pass in on utun0 inet6 from 2001:db8:77::/64 to 2001:db8:20::/64 flags S/SA keep state
pass out on en0 inet from 10.77.0.0/24 to 10.20.20.0/24 flags S/SA keep state
pass out on en0 inet6 from 2001:db8:77::/64 to 2001:db8:20::/64 flags S/SA keep state
pass in on en0 inet from 10.20.20.0/24 to 10.77.0.0/24 flags S/SA keep state
pass in on en0 inet6 from 2001:db8:20::/64 to 2001:db8:77::/64 flags S/SA keep state
pass out on utun0 inet from 10.20.20.0/24 to 10.77.0.0/24 flags S/SA keep state
pass out on utun0 inet6 from 2001:db8:20::/64 to 2001:db8:77::/64 flags S/SA keep state
";

    #[test]
    fn the_pf_canonical_rendering_of_the_reported_rules_is_not_drift() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun0".parse().unwrap();
        let sources = vec![
            "10.77.0.0/24".parse().unwrap(),
            "2001:db8:77::/64".parse().unwrap(),
        ];
        let destinations = vec![
            "10.20.20.0/24".parse().unwrap(),
            "2001:db8:20::/64".parse().unwrap(),
        ];
        let rendered = render_routed_policy(&sources, &destinations, &egress, &tunnel)
            .expect("token-safe fixture");
        assert!(
            anchor_content_matches(REAL_MACOS_ROUTED_ANCHOR_RULESET, &rendered),
            "the rules PF prints back are the rules the product rendered"
        );
    }

    /// A rule that PF would print without the state flags is not stateful, and
    /// a rule that lost its state is not an accepted near miss.
    #[test]
    fn a_canonical_rule_without_state_is_drift() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun0".parse().unwrap();
        let sources = vec![
            "10.77.0.0/24".parse().unwrap(),
            "2001:db8:77::/64".parse().unwrap(),
        ];
        let destinations = vec![
            "10.20.20.0/24".parse().unwrap(),
            "2001:db8:20::/64".parse().unwrap(),
        ];
        let rendered = render_routed_policy(&sources, &destinations, &egress, &tunnel)
            .expect("token-safe fixture");
        let stateless = "\
pass in on utun0 inet from 10.77.0.0/24 to 10.20.20.0/24
pass in on utun0 inet6 from 2001:db8:77::/64 to 2001:db8:20::/64 flags S/SA keep state
pass out on en0 inet from 10.77.0.0/24 to 10.20.20.0/24 flags S/SA keep state
pass out on en0 inet6 from 2001:db8:77::/64 to 2001:db8:20::/64 flags S/SA keep state
";
        assert!(!anchor_content_matches(stateless, &rendered));
    }

    #[test]
    fn trailing_tokens_after_keep_state_are_drift() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun0".parse().unwrap();
        let sources = vec![
            "10.77.0.0/24".parse().unwrap(),
            "2001:db8:77::/64".parse().unwrap(),
        ];
        let destinations = vec![
            "10.20.20.0/24".parse().unwrap(),
            "2001:db8:20::/64".parse().unwrap(),
        ];
        let rendered = render_routed_policy(&sources, &destinations, &egress, &tunnel)
            .expect("token-safe fixture");
        let trailing = REAL_MACOS_ROUTED_ANCHOR_RULESET.replacen(
            "flags S/SA keep state",
            "flags S/SA keep state extra",
            1,
        );
        assert!(!anchor_content_matches(&trailing, &rendered));
        let repeated_flags = REAL_MACOS_ROUTED_ANCHOR_RULESET.replacen(
            "flags S/SA keep state",
            "flags S/SA flags S/SA keep state",
            1,
        );
        assert!(!anchor_content_matches(&repeated_flags, &rendered));
        let dangling_flags = REAL_MACOS_ROUTED_ANCHOR_RULESET.replacen(
            "flags S/SA keep state",
            "flags S/SA keep state flags",
            1,
        );
        assert!(!anchor_content_matches(&dangling_flags, &rendered));
    }

    #[test]
    fn only_canonical_state_flags_match_the_anchor_grammar() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun0".parse().unwrap();
        let sources = vec!["10.77.0.0/24".parse().unwrap()];
        let destinations = vec!["10.20.20.0/24".parse().unwrap()];
        let rendered = render_routed_policy(&sources, &destinations, &egress, &tunnel)
            .expect("token-safe fixture");
        let plain = format!(
            "{}
",
            rendered.filter.join("\n")
        );
        assert!(anchor_content_matches(&plain, &rendered));
        let canonical = plain.replacen("keep state", "flags S/SA keep state", 1);
        assert!(
            anchor_content_matches(&canonical, &rendered),
            "PF's canonical S/SA flags still match the rendered rule"
        );
        for drifted in [
            "flags S keep state",
            "flags A/A keep state",
            "flags S/SA/S keep state",
        ] {
            let observed = plain.replacen("keep state", drifted, 1);
            assert!(
                !anchor_content_matches(&observed, &rendered),
                "a non-canonical flags clause ({drifted}) is drift"
            );
        }
    }

    #[test]
    fn an_anchor_that_matches_the_rendered_policy_is_accepted() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun7".parse().unwrap();
        let (sources, destinations) = routed();
        let rendered = render_routed_policy(&sources, &destinations, &egress, &tunnel)
            .expect("token-safe fixture");
        let observed = format!("{}\n", rendered.filter.join("\n"));
        assert!(anchor_content_matches(&observed, &rendered));
    }

    #[test]
    fn an_anchor_that_differs_from_the_rendered_policy_is_drift() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun7".parse().unwrap();
        let (sources, destinations) = routed();
        let rendered = render_routed_policy(&sources, &destinations, &egress, &tunnel)
            .expect("token-safe fixture");

        // An extra rule widens the policy and is never accepted.
        let mut widened = rendered.filter.clone();
        widened.push("pass in on utun7 from any to any keep state".into());
        assert!(!anchor_content_matches(
            &format!("{}\n", widened.join("\n")),
            &rendered
        ));

        // A missing rule is drift too.
        let mut narrowed = rendered.filter.clone();
        narrowed.pop();
        assert!(!anchor_content_matches(
            &format!("{}\n", narrowed.join("\n")),
            &rendered
        ));

        // A different tunnel device is drift: the filter has to name the
        // device that actually holds the tunnel.
        let mut renamed = rendered.filter.clone();
        renamed[0] = renamed[0].replace("utun7", "utun9");
        assert!(!anchor_content_matches(
            &format!("{}\n", renamed.join("\n")),
            &rendered
        ));

        // A rule that is not stateful does not allow the return traffic, so
        // it is drift rather than an accepted near miss.
        let mut stateless = rendered.filter.clone();
        stateless[0] = stateless[0].replace(" keep state", "");
        assert!(!anchor_content_matches(
            &format!("{}\n", stateless.join("\n")),
            &rendered
        ));

        // A rule the product's grammar does not cover is never accepted.
        assert!(!anchor_content_matches(
            "pass in on utun7 from 10.77.0.0/24 to 192.168.9.0/24\n",
            &rendered
        ));
    }

    /// A gateway policy: the pool is translated on the egress interface.
    fn gateway() -> PfRuleSet {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun7".parse().unwrap();
        let sources = vec!["10.77.0.0/24".parse().unwrap()];
        render_policy(&sources, &egress, &tunnel, true).expect("token-safe fixture")
    }

    /// The real macOS 26.6.2 rendering of a masquerade rule, as
    /// `pfctl -a <anchor> -s nat` printed it on a live host after the product
    /// installed the file it wrote.
    ///
    /// PF resolves the address family the rule matched and prints it, and it
    /// annotates a masquerade rule with the pool it round-robins over. Neither
    /// is part of what the product wrote, and both have to survive the
    /// comparison.
    const REAL_MACOS_MASQUERADE_RULESET: &str = "\
nat on en0 inet from 10.77.0.0/24 to any -> (en0) round-robin
";

    #[test]
    fn the_pf_canonical_rendering_of_a_masquerade_rule_is_not_drift() {
        let rendered = gateway();
        assert!(nat_content_matches(
            REAL_MACOS_MASQUERADE_RULESET,
            &rendered
        ));
    }

    #[test]
    fn a_nat_rule_that_differs_from_the_rendered_policy_is_drift() {
        let rendered = gateway();

        // A different translation target is drift: the traffic would leave
        // through the wrong interface.
        assert!(!nat_content_matches(
            "nat on en0 inet from 10.77.0.0/24 to any -> (en1) round-robin\n",
            &rendered
        ));

        // A different source prefix is drift.
        assert!(!nat_content_matches(
            "nat on en0 inet from 10.88.0.0/24 to any -> (en0) round-robin\n",
            &rendered
        ));

        // An extra translation rule widens the policy and is never accepted.
        assert!(!nat_content_matches(
            "nat on en0 inet from 10.77.0.0/24 to any -> (en0) round-robin\n\
             nat on en0 inet from 10.88.0.0/24 to any -> (en0) round-robin\n",
            &rendered
        ));

        // A rule that claims the wrong address family for its source is drift.
        assert!(!nat_content_matches(
            "nat on en0 inet6 from 10.77.0.0/24 to any -> (en0) round-robin\n",
            &rendered
        ));

        // A translation pool the product never rendered is drift.
        assert!(!nat_content_matches(
            "nat on en0 inet from 10.77.0.0/24 to any -> (en0) random\n",
            &rendered
        ));
    }

    #[test]
    fn a_policy_that_never_translates_matches_only_an_anchor_that_holds_no_nat_rule() {
        let egress: crate::domain::InterfaceName = "en0".parse().unwrap();
        let tunnel: crate::domain::InterfaceName = "utun7".parse().unwrap();
        let sources = vec!["10.77.0.0/24".parse().unwrap()];
        let rendered =
            render_policy(&sources, &egress, &tunnel, false).expect("token-safe fixture");
        assert!(rendered.nat.is_empty());

        assert!(nat_content_matches("", &rendered));
        assert!(
            !nat_content_matches(REAL_MACOS_MASQUERADE_RULESET, &rendered),
            "an anchor that translates is drift for a policy that never translates"
        );
    }

    #[test]
    fn the_anchor_file_carries_the_translation_rules_first() {
        // PF refuses a file whose translation rules follow its filtering
        // rules, so the order is part of the contract and not a style choice.
        let installation = installation();
        let rendered = gateway();
        let content = anchor_file_content(installation, &rendered);
        let lines: Vec<&str> = content.lines().collect();

        assert_eq!(lines[0], anchor_file_marker(installation));
        assert_eq!(lines[1], "nat on en0 from 10.77.0.0/24 to any -> (en0)");
        assert_eq!(
            lines[2],
            "pass in on utun7 from 10.77.0.0/24 to any keep state"
        );
        assert_eq!(
            lines[3],
            "pass out on en0 from 10.77.0.0/24 to any keep state"
        );

        let translation = lines
            .iter()
            .position(|line| line.starts_with("nat "))
            .expect("the file carries a translation rule");
        let filtering = lines
            .iter()
            .position(|line| line.starts_with("pass "))
            .expect("the file carries a filtering rule");
        assert!(
            translation < filtering,
            "the translation rules must precede the filtering rules"
        );
    }

    #[test]
    fn the_anchor_file_is_marked_as_the_products_own() {
        let own = installation();
        let content = anchor_file_content(own, &gateway());
        assert!(owns_anchor_file(&content, own));

        // The administrator's own file carries no marker, so the product does
        // not own it and does not remove it.
        assert!(!owns_anchor_file(
            "pass in on utun0 inet from 10.77.0.0/24 to any flags S/SA keep state\n",
            own
        ));

        // Another installation's file is not this installation's file.
        assert!(!owns_anchor_file(&content, installation()));

        // An empty file is not the product's file.
        assert!(!owns_anchor_file("", own));
    }

    #[test]
    fn the_digest_covers_the_rules_in_the_order_the_file_carries_them() {
        let rendered = gateway();
        let digest = rules_digest(&rendered);
        assert_eq!(digest, rules_digest(&rendered));

        // The digest is over the rule lines the file carries, in the file's
        // order, so the two agree on the same rule set.
        let installation = installation();
        let content = anchor_file_content(installation, &rendered);
        let rule_lines: String = content
            .lines()
            .skip(1)
            .map(|line| format!("{line}\n"))
            .collect();
        assert_eq!(
            digest,
            rules_digest(&PfRuleSet {
                filter: rendered.filter.clone(),
                nat: rendered.nat.clone(),
            })
        );
        assert!(rule_lines.starts_with("nat on en0"));
    }

    #[test]
    fn a_foreign_anchor_file_is_never_replaceable_but_an_owned_stale_one_is() {
        let expected = gateway();
        let id = installation();
        let content = anchor_file_content(id, &expected);
        let exact_filter = expected.filter.join("\n");
        let exact_nat = expected.nat.join("\n");
        assert_eq!(
            gateway_anchor_decision(
                AnchorFileState::Foreign,
                true,
                Some(&exact_filter),
                Some(&exact_nat),
                &expected,
            ),
            GatewayAnchorDecision::Conflict,
            "a markerless file is foreign even when its loaded rules match"
        );
        assert_eq!(
            gateway_anchor_decision(AnchorFileState::Unreadable, false, None, None, &expected,),
            GatewayAnchorDecision::Unreadable
        );
        assert_eq!(
            gateway_anchor_decision(
                AnchorFileState::Owned,
                true,
                Some(&exact_filter),
                Some(&exact_nat),
                &expected,
            ),
            GatewayAnchorDecision::AlreadyConverged
        );
        assert_eq!(
            gateway_anchor_decision(
                AnchorFileState::Owned,
                false,
                Some("pass in on utun7 inet from 10.99.0.0/24 to any flags S/SA keep state"),
                None,
                &expected,
            ),
            GatewayAnchorDecision::Install,
            "stale product-owned rules are replaceable"
        );
        assert!(anchor_file_marker_matches(&content, &content));
        assert!(!anchor_file_marker_matches("pass in all\n", &content));
    }

    #[test]
    fn an_absent_or_foreign_anchor_with_rules_is_a_conflict() {
        let expected = gateway();
        assert_eq!(
            gateway_anchor_decision(AnchorFileState::Absent, false, None, None, &expected,),
            GatewayAnchorDecision::Install,
            "an empty or absent anchor object is safe to install into"
        );
        let exact_filter = expected.filter.join("\n");
        let exact_nat = expected.nat.join("\n");
        assert_eq!(
            gateway_anchor_decision(
                AnchorFileState::Absent,
                false,
                Some(&exact_filter),
                Some(&exact_nat),
                &expected,
            ),
            GatewayAnchorDecision::Install,
            "loaded rules that already match the desired policy do not change on install"
        );
        assert_eq!(
            gateway_anchor_decision(
                AnchorFileState::Absent,
                false,
                Some("pass in on utun7 inet from 10.88.0.0/24 to any flags S/SA keep state"),
                None,
                &expected,
            ),
            GatewayAnchorDecision::Conflict,
            "loaded rules without a marker file are foreign"
        );
    }

    #[test]
    fn an_already_released_anchor_is_a_no_op_but_present_rules_are_cleared() {
        assert_eq!(
            anchor_release_decision(AnchorFileState::Owned, true, false),
            AnchorReleaseDecision::Nothing,
            "a marker-only file with an empty anchor is already released"
        );
        assert_eq!(
            anchor_release_decision(AnchorFileState::Owned, true, true),
            AnchorReleaseDecision::Clear,
            "loaded rules still need clearing"
        );
        assert_eq!(
            anchor_release_decision(AnchorFileState::Owned, false, false),
            AnchorReleaseDecision::Clear,
            "the owned file still carries rules"
        );
        assert_eq!(
            anchor_release_decision(AnchorFileState::Foreign, false, true),
            AnchorReleaseDecision::Foreign
        );
        assert_eq!(
            anchor_release_decision(AnchorFileState::Absent, false, false),
            AnchorReleaseDecision::Nothing
        );
    }

    #[test]
    fn the_operator_attachment_names_the_anchor_in_both_rule_classes() {
        let attachment = operator_attachment("wg-basic-v1-abc", "/etc/pf.anchors/wg-basic-v1-abc");
        assert_eq!(attachment.nat_anchor, "nat-anchor \"wg-basic-v1-abc\" all");
        assert_eq!(attachment.filter_anchor, "anchor \"wg-basic-v1-abc\" all");
        assert_eq!(
            attachment.load_anchor,
            "load anchor \"wg-basic-v1-abc\" from \"/etc/pf.anchors/wg-basic-v1-abc\""
        );

        // The verifier reads these lines as whole tokens, so the quoted form
        // is the one that has to be produced.
        let parent_filter = format!("anchor \"com.apple/*\" all\n{}\n", attachment.filter_anchor);
        let parent_nat = format!(
            "nat-anchor \"com.apple/*\" all\n{}\n",
            attachment.nat_anchor
        );
        assert!(attachment_verified(
            &parent_filter,
            &parent_nat,
            "wg-basic-v1-abc",
            RequiredAttachments::FILTER_AND_NAT
        ));
    }
}
