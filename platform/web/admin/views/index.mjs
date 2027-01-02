// Route table. Views are loaded on demand.
// Pages about the signed-in person: in the account menu, not in the sidebar.
export const MENU_ROUTES = ["security"];
export const ROUTES = {
  overview: { title: "Overview", load: () => import("./overview.mjs") },
  employees: { title: "Employees", load: () => import("./employees.mjs") },
  devices: { title: "Devices", load: () => import("./devices.mjs") },
  enrollment: { title: "Enrollment", load: () => import("./enrollment.mjs") },
  applications: { title: "Applications", load: () => import("./applications.mjs") },
  packages: { title: "Packages", load: () => import("./packages.mjs") },
  policies: { title: "Policies", load: () => import("./policies.mjs") },
  rollouts: { title: "Rollouts", load: () => import("./rollouts.mjs") },
  monitoring: { title: "Monitoring", load: () => import("./monitoring.mjs") },
  security: { title: "Your sign-in", load: () => import("./security.mjs") },
  audit: { title: "Audit", action: "audit.view", load: () => import("./audit.mjs") },
};
