//! The `defender-hunting` skill, served through the MCP Skills extension (`skills/list`,
//! `skills/get`) with its files readable as resources. The prompts render the same files.

use std::sync::LazyLock;

use rmcp::model::{
    CacheScope, GetSkillResult, ListResourcesResult, ListSkillsResult, ReadResourceResult,
    Resource, ResourceContents, Skill, SkillFrontmatter, SkillResource, SkillResources,
};

/// Name of the skill (the URI segment before `SKILL.md`).
pub const SKILL_NAME: &str = "defender-hunting";

/// URI of the skill's `SKILL.md`.
pub const SKILL_URI: &str = "skill://defender-hunting/SKILL.md";

const BASE: &str = "skill://defender-hunting/";

/// The skill's frontmatter description.
pub const DESCRIPTION: &str = "Threat hunting and investigation in Microsoft Defender XDR with this server's read-only tools - KQL Advanced Hunting through defender_hunting, IOC sweeps, incident investigation, compromised-account and persistence playbooks. Load before the first hunting query.";

/// How long clients may cache skill listings and files (the files are compiled in).
pub const TTL_MS: u64 = 3_600_000;

const MARKDOWN: &str = "text/markdown";

/// Entry point: the hunt loop, routing table and rules.
pub const SKILL_MD: &str = include_str!("skills/defender-hunting/SKILL.md");
/// KQL reference; also the body of the `kql_hunting_skill` prompt.
pub const KQL: &str = include_str!("skills/defender-hunting/references/kql.md");
/// Technique queries (baselines, beaconing, ancestry, lateral movement...).
pub const TECHNIQUES: &str = include_str!("skills/defender-hunting/references/techniques.md");
/// IOC sweep playbook; also the body of the `ioc_sweep_skill` prompt.
pub const IOC_SWEEP: &str = include_str!("skills/defender-hunting/references/ioc-sweep.md");
/// Incident playbook; also the body of the `incident_investigation_skill` prompt.
pub const INCIDENT_INVESTIGATION: &str =
    include_str!("skills/defender-hunting/references/incident-investigation.md");
/// Compromised-account playbook; also the body of the `compromised_user_skill` prompt.
pub const COMPROMISED_USER: &str =
    include_str!("skills/defender-hunting/references/compromised-user.md");
/// Persistence playbook; also the body of the `persistence_hunt_skill` prompt.
pub const PERSISTENCE: &str = include_str!("skills/defender-hunting/references/persistence.md");

/// Every file of the skill: path relative to the skill directory, and its text.
pub const FILES: [(&str, &str); 7] = [
    ("SKILL.md", SKILL_MD),
    ("references/kql.md", KQL),
    ("references/techniques.md", TECHNIQUES),
    ("references/ioc-sweep.md", IOC_SWEEP),
    (
        "references/incident-investigation.md",
        INCIDENT_INVESTIGATION,
    ),
    ("references/compromised-user.md", COMPROMISED_USER),
    ("references/persistence.md", PERSISTENCE),
];

static SKILL: LazyLock<Skill> = LazyLock::new(|| {
    Skill::new(
        SKILL_URI,
        SkillFrontmatter::new(SKILL_NAME, DESCRIPTION),
        SkillResources::Files(
            FILES
                .iter()
                .map(|(path, text)| {
                    SkillResource::from_bytes(format!("{BASE}{path}"), text.as_bytes())
                })
                .collect(),
        ),
    )
});

/// `skills/list`: the one skill this server serves.
pub fn list_skills() -> ListSkillsResult {
    ListSkillsResult::with_all_items(vec![SKILL.clone()])
        .with_ttl_ms(TTL_MS)
        .with_cache_scope(CacheScope::Public)
}

/// `skills/get`: the skill whose `SKILL.md` is at `uri`.
pub fn get_skill(uri: &str) -> Option<GetSkillResult> {
    (uri == SKILL_URI).then(|| {
        GetSkillResult::new(SKILL.clone())
            .with_ttl_ms(TTL_MS)
            .with_cache_scope(CacheScope::Public)
    })
}

/// `resources/list`: every file of the skill.
pub fn list_resources() -> ListResourcesResult {
    let resources = FILES
        .iter()
        .map(|(path, text)| {
            let resource = Resource::new(format!("{BASE}{path}"), format!("{SKILL_NAME}/{path}"))
                .with_mime_type(MARKDOWN)
                .with_size(text.len() as u64);
            if *path == "SKILL.md" {
                resource
                    .with_title("Defender hunting skill")
                    .with_description(DESCRIPTION)
            } else {
                resource
            }
        })
        .collect();
    ListResourcesResult::with_all_items(resources)
        .with_ttl_ms(TTL_MS)
        .with_cache_scope(CacheScope::Public)
}

/// `resources/read`: the skill file at `uri`, if there is one.
pub fn read(uri: &str) -> Option<ReadResourceResult> {
    let path = uri.strip_prefix(BASE)?;
    let (_, text) = FILES.iter().find(|(p, _)| *p == path)?;
    Some(
        ReadResourceResult::new(vec![
            ResourceContents::text(*text, uri).with_mime_type(MARKDOWN),
        ])
        .with_ttl_ms(TTL_MS)
        .with_cache_scope(CacheScope::Public),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fenced KQL blocks of a markdown file.
    fn kql_blocks(md: &str) -> Vec<String> {
        let mut blocks = Vec::new();
        let mut current: Option<Vec<&str>> = None;
        for line in md.lines() {
            match (&mut current, line.trim()) {
                (None, "```kql") => current = Some(Vec::new()),
                (Some(lines), "```") => {
                    blocks.push(lines.join("\n"));
                    current = None;
                }
                (Some(lines), _) => lines.push(line),
                (None, _) => {}
            }
        }
        blocks
    }

    #[test]
    fn the_skill_validates() {
        SKILL.validate().expect("valid skill");
        rmcp::model::validate_skills(std::slice::from_ref(&*SKILL)).expect("valid skill set");
    }

    #[test]
    fn skill_md_frontmatter_matches_the_manifest() {
        let head = format!("---\nname: {SKILL_NAME}\ndescription: {DESCRIPTION}\n---");
        assert!(SKILL_MD.starts_with(&head), "{SKILL_MD}");
    }

    #[test]
    fn every_example_passes_validate() {
        let placeholders = [
            ("<lookback>", "7d"),
            ("<device name>", "host01"),
            ("<device>", "host01"),
            ("<account>", "jdoe@contoso.com"),
            ("<alert id>", "da0001"),
            ("<DeviceId>", "abc"),
            ("<first activity, UTC>", "2026-11-01T10:00:00Z"),
        ];
        let mut count = 0;
        for (path, text) in FILES {
            for block in kql_blocks(text) {
                let q = placeholders
                    .iter()
                    .fold(block, |q, (from, to)| q.replace(from, to));
                let v = crate::hunting::validate(&q);
                assert!(v.is_valid(), "{path}: {:?}\n---\n{q}", v.findings);
                let unknown: Vec<_> = v
                    .findings
                    .iter()
                    .filter(|f| f.code == "unknown_table")
                    .collect();
                assert!(unknown.is_empty(), "{path}: {unknown:?}\n---\n{q}");
                count += 1;
            }
        }
        assert!(count >= 20, "found {count} KQL examples");
    }

    #[test]
    fn no_deprecated_any_aggregate() {
        let any = regex::Regex::new(r"(^|[^_a-z])any\(").unwrap();
        for (path, text) in FILES {
            assert!(!any.is_match(text), "{path} uses any(); use take_any()");
        }
    }

    #[test]
    fn reads_every_file_and_matches_the_manifest() {
        let SkillResources::Files(manifest) = &SKILL.resources else {
            panic!("skill manifest is not a file list");
        };
        assert_eq!(manifest.len(), FILES.len());
        for ((path, text), entry) in FILES.iter().zip(manifest) {
            let uri = format!("{BASE}{path}");
            assert_eq!(entry.uri, uri);
            assert_eq!(
                entry.digest,
                SkillResource::from_bytes(uri.clone(), text.as_bytes()).digest
            );
            let read = read(&uri).expect("skill file");
            match &read.contents[0] {
                ResourceContents::TextResourceContents {
                    text: got,
                    mime_type,
                    ..
                } => {
                    assert_eq!(got, text);
                    assert_eq!(mime_type.as_deref(), Some(MARKDOWN));
                }
                other => panic!("unexpected contents {other:?}"),
            }
        }
        assert!(read("skill://defender-hunting/other.md").is_none());
        assert!(get_skill("skill://defender-hunting/other/SKILL.md").is_none());
    }
}
