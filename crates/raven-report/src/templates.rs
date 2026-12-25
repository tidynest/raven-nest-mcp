//! Ready-made texts for vulnerabilities that turn up in most engagements.
//!
//! `save_finding` takes a template's id and fills the fields the caller left
//! out, so only the target, the tool and the evidence have to be written.

use crate::finding::Severity;

/// The texts of one common vulnerability.
#[derive(Debug)]
pub struct FindingTemplate {
    /// Name the caller picks it by.
    pub id: &'static str,
    pub title: &'static str,
    /// Usual severity. The caller can set another one.
    pub severity: Severity,
    pub description: &'static str,
    pub remediation: &'static str,
    /// OWASP Top 10 category.
    pub owasp_category: &'static str,
}

/// Every template. `SaveFindingRequest::template` in `raven-server` lists the
/// ids in its schema description, so a new one goes there too.
pub static TEMPLATES: [FindingTemplate; 3] = [
    FindingTemplate {
        id: "directory-listing",
        title: "Directory listing enabled",
        severity: Severity::Medium,
        description: "The web server returns an index of the files in a directory that has no \
                      default page. Anyone who can reach it can browse the files there, which \
                      may include backups, configuration or source code that no page links to.",
        remediation: "Turn off automatic directory indexes in the web server, for example with \
                      `Options -Indexes` in Apache or `autoindex off` in nginx. Move files that \
                      are not meant for visitors out of the web root.",
        owasp_category: "A05:2021 Security Misconfiguration",
    },
    FindingTemplate {
        id: "missing-security-headers",
        title: "Missing HTTP security headers",
        severity: Severity::Low,
        description: "Responses lack one or more headers that tell the browser to apply extra \
                      protection, such as Content-Security-Policy, Strict-Transport-Security, \
                      X-Content-Type-Options or X-Frame-Options. Their absence is not a hole by \
                      itself, but it makes attacks such as cross-site scripting, clickjacking \
                      and protocol downgrade easier to carry out.",
        remediation: "Send the missing headers on every response, from the web server or the \
                      application. Start Content-Security-Policy in report-only mode, so that it \
                      does not break pages while it is tuned.",
        owasp_category: "A05:2021 Security Misconfiguration",
    },
    FindingTemplate {
        id: "default-credentials",
        title: "Default credentials accepted",
        severity: Severity::Critical,
        description: "The service accepts a username and password that ship with the product. \
                      Such logins are published in manuals and wordlists, so anyone who can \
                      reach the service can sign in with the rights of that account.",
        remediation: "Change the password to a strong and unique one, or disable the account. \
                      Check the logs for earlier use of the default login, and restrict who can \
                      reach the login from the network.",
        owasp_category: "A07:2021 Identification and Authentication Failures",
    },
];

/// The template with this exact id.
pub fn find(id: &str) -> Option<&'static FindingTemplate> {
    TEMPLATES.iter().find(|t| t.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_every_text_is_filled() {
        let ids: std::collections::HashSet<&str> = TEMPLATES.iter().map(|t| t.id).collect();
        assert_eq!(ids.len(), TEMPLATES.len());
        for t in &TEMPLATES {
            for text in [
                t.id,
                t.title,
                t.description,
                t.remediation,
                t.owasp_category,
            ] {
                assert!(!text.trim().is_empty(), "blank text in {}", t.id);
                assert!(!text.contains("  "), "line join left a gap in {}", t.id);
            }
        }
    }

    #[test]
    fn find_matches_the_exact_id() {
        assert_eq!(
            find("directory-listing").unwrap().title,
            "Directory listing enabled"
        );
        assert!(find("Directory-Listing").is_none());
        assert!(find("").is_none());
    }
}
