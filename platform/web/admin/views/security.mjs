// Your sign-in: the administrator's or helpdesk person's own authenticator, also without an employee record.
import { securityPage } from "/shared/security-page.mjs";

export const render = ({ api }) => securityPage(api);
