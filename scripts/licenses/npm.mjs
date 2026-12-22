// Checks the licenses of the npm packages in web/package-lock.json against an
// allowlist, and lists the packages that are part of the panel bundle.
//
//   node scripts/licenses/npm.mjs check          exit 1 if a license is not allowed
//   node scripts/licenses/npm.mjs list           "name|version|license" of the shipped packages
//
// Shipped packages are those that the lock file does not mark as `dev`: they
// end up in the bundle that the binary serves. The others are build tools and
// are not distributed, so MPL-2.0 (file-level copyleft) is allowed for them
// only. The lock file records the `license` of every package.
import { readFileSync } from "node:fs";

const allowed = ["MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "0BSD", "Unlicense"];
const allowedBuildOnly = [...allowed, "MPL-2.0"];

const lock = JSON.parse(readFileSync(new URL("../../web/package-lock.json", import.meta.url), "utf8"));

/** Whether an SPDX expression of the form `A`, `A OR B` or `A AND B` is covered by the list. */
function covered(expression, list) {
  const text = String(expression).replace(/[()]/g, " ").trim();
  if (text === "") {
    return false;
  }
  const tokens = text.split(/\s+/);
  const ors = tokens.includes("OR");
  const ands = tokens.includes("AND");
  if (ors && ands) {
    return false; // too complex to judge here: a person has to look
  }
  const ids = tokens.filter((t) => t !== "OR" && t !== "AND");
  return ors ? ids.some((id) => list.includes(id)) : ids.every((id) => list.includes(id));
}

const packages = Object.entries(lock.packages)
  .filter(([path]) => path !== "")
  .map(([path, p]) => ({ name: path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length), version: p.version, license: p.license, dev: p.dev === true }));

if (process.argv[2] === "list") {
  for (const p of packages.filter((p) => !p.dev).sort((a, b) => a.name.localeCompare(b.name))) {
    console.log(`${p.name}|${p.version}|${p.license}`);
  }
} else if (process.argv[2] === "check") {
  const bad = packages.filter((p) => !covered(p.license ?? "", p.dev ? allowedBuildOnly : allowed));
  for (const p of bad) {
    console.error(`npm: ${p.name}@${p.version} has the license ${p.license ?? "(none recorded)"}, which is not allowed${p.dev ? "" : " for a package of the panel bundle"}`);
  }
  if (bad.length > 0) {
    process.exit(1);
  }
  console.log(`npm: ${packages.length} packages, all licenses allowed (${packages.filter((p) => !p.dev).length} in the bundle)`);
} else {
  console.error("usage: npm.mjs check|list");
  process.exit(2);
}
