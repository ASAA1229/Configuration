# Auth0 setup for the Configuration platform (owner steps)

The Configuration web apps sign in with the Auth0 tenant `https://dev-w6xjx46hg3jssm5m.us.auth0.com/` when they are opened on a public host name (Vercel, or `https://config.<ip-with-dashes>.sslip.io` on the Oracle VM). The server accepts those users once it runs with the `OIDC_*` settings in [deploy/oracle/README.md](../../deploy/oracle/README.md).

Nothing on this page was done by an agent: these steps are for the owner in the Auth0 dashboard. No client secret is needed; both applications are public (PKCE) clients.

## 1. Post-login Action (roles into the tokens)

1. Auth0 Dashboard > Actions > Library > Create Action > Build from scratch. Name: `Configuration roles`. Trigger: Login / Post Login.
2. Replace the code with the whole content of [auth0-post-login-action.cjs](auth0-post-login-action.cjs). No secrets and no dependencies.
3. Deploy, then Actions > Triggers > post-login: drag `Configuration roles` into the flow and Apply.

What it adds:

| Claim | ID token | Access token | Used by |
| --- | --- | --- | --- |
| `https://asaa1229/roles` | yes | yes | web (`rolesClaim`) shows screens; server (`OIDC_ROLES_CLAIM`) enforces permissions |
| `https://asaa1229/email`, `https://asaa1229/email_verified`, `https://asaa1229/name` | | yes | server links the sign-in to an employee record by verified email |
| `https://asaa1229/sid` | | yes | server session list and revocation |

Only the Configuration roles `config-admin`, `config-helpdesk` and `employee` are passed on.

## 2. Give users roles

Either way works; the Action merges both:

- User Management > Users > (user) > Details > `app_metadata`: `{ "roles": ["config-admin"] }`
- User Management > Roles: create roles named exactly `config-admin`, `config-helpdesk`, `employee`, and assign them to users.

Employees also need an employee record in the Configuration admin app with the same, verified email address. A role label on that record (for example "developer") only targets policies and packages; it gives no access.

The dashboard and the portal share one Auth0 session. Somebody who is signed in to the dashboard therefore reaches the portal with the same account. "Use a different account" (on the "No access" page and behind the settings icon) sends `prompt=login`, for which Auth0 shows its sign-in page even while that session is open.

## 3. API

APIs > `https://asaa-api.asaa1229` (already exists as the tenant default audience): signing algorithm RS256 (the server accepts RS256 only). For first-party apps, turn on "Allow Skipping User Consent".

## 4. Applications

For both applications, Configuration Admin (`Gfzphn65Vmfrw1PGEEwYJyyZ4HiWrkTH`) and Configuration Portal (`7NnO2pvEmFWfckE6GS63qa2ClQx5tlxH`): Application Type "Single Page Application", Token Endpoint Authentication Method "None".

Replace `<ip-with-dashes>` with the VM's public IP written with dashes (for example `140-238-1-2`). Keep the Vercel URLs that are already there.

| Setting | Admin app | Portal app |
| --- | --- | --- |
| Allowed Callback URLs | `https://config.<ip-with-dashes>.sslip.io/admin/` | `https://config.<ip-with-dashes>.sslip.io/portal/` |
| Allowed Logout URLs | `https://config.<ip-with-dashes>.sslip.io/admin/` | `https://config.<ip-with-dashes>.sslip.io/portal/` |
| Allowed Web Origins | `https://config.<ip-with-dashes>.sslip.io` | `https://config.<ip-with-dashes>.sslip.io` |
| Allowed Origins (CORS) | `https://config.<ip-with-dashes>.sslip.io` | `https://config.<ip-with-dashes>.sslip.io` |

The callback and logout URLs must match exactly, including the trailing slash.

Sign-out ends the Auth0 session only when the tenant publishes an `end_session_endpoint` (Settings > Advanced > "RP-Initiated Logout End Session Endpoint Discovery"). Without it, sign-out clears the app's tokens and returns to the page, and the next sign-in may skip the password prompt.
