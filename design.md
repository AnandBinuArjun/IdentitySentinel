# Design system and UX
Dark enterprise console, restrained cyan accent, high contrast, no decorative cyberpunk clutter. Use semantic tokens: background #0B1220, surface #142033, text #F1F5F9, muted #A7B6CA, accent #38BDF8, critical #F87171, warning #FBBF24, success #4ADE80. Verify actual contrast for all states; never rely on colour alone. Inter or system sans; monospace for IDs and logs. 8px spacing grid, 8px radius, responsive sidebar and breadcrumbs.

## Navigation and screens
| Screen | Content and interaction |
|---|---|
| Overview | Identity counts, privileged exposure, open incidents, review completion, connector freshness; filter by provider and source |
| Inventory | Searchable paginated users, groups, service principals; detail drawer with memberships and evidence |
| Identity graph | Bounded graph with privilege paths, edge evidence and accessible tabular alternative |
| PAM | Standing privilege inventory, access requests, approval queue, active grants, expiry failures |
| IGA | Review campaigns, owner decisions, lifecycle simulations, overdue reviews |
| Conditional Access | Policy coverage, exclusions, report-only status, unknown/licence-limited findings |
| ITDR | Alert queue, incident timeline, related identities, evidence and investigation notes |
| Zero Trust | Policy editor, decision simulator, explanation and version history |
| Remediation | Proposal, impact preview, independent approval, verification and rollback guidance |
| Integrations | Connector setup, permission checklist, sync history, Splunk delivery health |
| Reports | Executive summary, access review, incident and posture exports |
| Audit | Filterable actor/action/target/outcome timeline |
| Settings | Tenant roles, retention, lab execution toggle and safety warnings |

## UX rules
Always show data source (synthetic fixture / authorised lab), last sync and incomplete coverage. Empty, loading, error, denied and stale states are distinct. No invented metrics. Critical actions require explicit scope preview and confirmation; disabled controls explain why. Tables support keyboard navigation, filters, pagination and accessible labels. Use text + icon for severity. Provide responsive layouts at 360, 768 and 1440px. Do not expose raw secrets or unredacted identity data in screenshots. Test keyboard-only workflows and contrast.
