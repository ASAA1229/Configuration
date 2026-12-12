// Container image verification: every image in this repository's compose files and Dockerfiles must be pinned by
// sha256 digest (policy IIP-3) and listed in policy/install-import-policy.json approvedDockerImages (IIP-4).
// Build-only images produced locally (a compose service with `build:` and no `image:`) are not references to pull.
// Complements checks/check-dependency-approval.mjs, which runs in organization-policy-ci.yml.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { classifyImageRef } from "../../checks/lib/docker-ref.mjs";
import { ROOT, walk } from "./lib.mjs";

const policy = JSON.parse(readFileSync(join(ROOT, "policy", "install-import-policy.json"), "utf8"));
const approved = new Set(policy.approvedDockerImages.map((i) => i.image));
const files = walk(".", (n) => /^(Dockerfile(\..*)?|docker-compose.*\.ya?ml|compose.*\.ya?ml)$/i.test(n));
let failures = 0, images = 0;
for (const file of files) {
  const text = readFileSync(join(ROOT, file), "utf8");
  const refs = [];
  if (/(^|\/)Dockerfile/i.test(file)) {
    const stages = new Set();
    for (const m of text.matchAll(/^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/gim)) {
      if (!stages.has(m[1].toLowerCase())) refs.push(m[1]);
      if (m[2]) stages.add(m[2].toLowerCase());
    }
  } else {
    for (const line of text.split(/\r?\n/)) {
      const m = /^\s*image:\s*(?:"([^"]*)"|'([^']*)'|(.+?))\s*(?:#.*)?$/i.exec(line);
      const ref = (m?.[1] ?? m?.[2] ?? m?.[3] ?? "").trim();
      if (ref) refs.push(ref);
    }
  }
  for (const ref of refs) {
    images++;
    const c = classifyImageRef(ref);
    const problems = [];
    if (c.level !== "immutable") problems.push(`not pinned by digest (${c.level}: ${c.reason})`);
    if (!approved.has(ref)) problems.push("not in approvedDockerImages");
    console.log(`${problems.length ? "FAIL" : "PASS"}  ${file}: ${ref}${problems.length ? "  <- " + problems.join("; ") : ""}`);
    failures += problems.length ? 1 : 0;
  }
}
console.log(`image verification: ${images} reference(s), ${failures} failure(s)`);
process.exit(failures ? 1 : 0);
