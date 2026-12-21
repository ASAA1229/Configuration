// Per-service bind check for docker compose files. Standard library only. Pure functions: no I/O.
//
// A service may bind 0.0.0.0 INSIDE its container (normal for Docker) only if every published port of that service is
// bound to a loopback address. Services with no published ports are internal to Docker and are accepted.
// Values are returned as rule results only; nothing is printed here.

const BIND_KEY = /^\s*-?\s*(HOST|BIND_HOST|BIND_ADDRESS|LISTEN_HOST)\s*[:=]\s*["']?([^"'\s#,]*)/;

function indentOf(line) {
  return line.length - line.trimStart().length;
}

function stripQuotes(s) {
  return s.trim().replace(/^["']|["']$/g, "");
}

// Parses top-level "services:" into { name: { binds: [{key, value}], ports: [string] } }.
export function parseComposeServices(text) {
  const services = {};
  const lines = text.replace(/^﻿/, "").split(/\r?\n/);
  let inServices = false;
  let servicesIndent = null;
  let current = null;
  let serviceIndent = null;
  let inPorts = false;
  let portsIndent = null;
  let inNetworks = false;
  let networksIndent = null;
  let networksIndentChild = null;

  for (const raw of lines) {
    if (!raw.trim() || raw.trim().startsWith("#")) continue;
    const ind = indentOf(raw);
    const trimmed = raw.trim();

    if (ind === 0) {
      inServices = /^services\s*:\s*$/.test(trimmed);
      current = null;
      inPorts = false;
      inNetworks = false;
      continue;
    }
    if (!inServices) continue;

    if (servicesIndent === null) servicesIndent = ind;
    if (ind === servicesIndent && /^[A-Za-z0-9_.-]+\s*:\s*$/.test(trimmed)) {
      current = trimmed.replace(/:\s*$/, "");
      serviceIndent = ind;
      services[current] = { binds: [], ports: [], networks: [] };
      inPorts = false;
      inNetworks = false;
      continue;
    }
    if (!current) continue;
    if (ind <= serviceIndent) { current = null; continue; }

    // Inline ports list: ports: ["127.0.0.1:8201:8201", "8080:80"]
    const inlinePorts = /^ports\s*:\s*\[(.*)\]\s*$/.exec(trimmed);
    if (inlinePorts) {
      for (const item of inlinePorts[1].split(",")) {
        if (item.trim()) services[current].ports.push(stripQuotes(item));
      }
      inPorts = false;
      continue;
    }
    // Service networks: list form ("- name") or map form ("name:" with optional settings below).
    const inlineNetworks = /^networks\s*:\s*\[(.*)\]\s*$/.exec(trimmed);
    if (inlineNetworks) {
      for (const item of inlineNetworks[1].split(",")) {
        if (item.trim()) services[current].networks.push(stripQuotes(item));
      }
      inNetworks = false;
      continue;
    }
    if (/^networks\s*:\s*$/.test(trimmed)) {
      inNetworks = true;
      networksIndentChild = null;
      networksIndent = ind;
      inPorts = false;
      continue;
    }
    if (inNetworks) {
      if (ind > networksIndent) {
        if (networksIndentChild === null) networksIndentChild = ind;
        if (ind === networksIndentChild) {
          const name = trimmed.startsWith("-") ? stripQuotes(trimmed.slice(1)) : trimmed.replace(/\s*:.*$/, "");
          if (name) services[current].networks.push(stripQuotes(name));
        }
        continue;
      }
      inNetworks = false;
      networksIndentChild = null;
    }
    if (/^ports\s*:\s*$/.test(trimmed)) {
      inPorts = true;
      portsIndent = ind;
      continue;
    }
    if (inPorts) {
      if (ind > portsIndent && trimmed.startsWith("-")) {
        services[current].ports.push(stripQuotes(trimmed.slice(1)));
        continue;
      }
      if (ind > portsIndent) continue; // long-syntax mapping lines under a list item
      inPorts = false;
    }

    const bind = BIND_KEY.exec(raw);
    if (bind) services[current].binds.push({ key: bind[1].toUpperCase(), value: bind[2] });
  }
  return services;
}

// A published port is loopback only when it names a loopback host explicitly: "127.0.0.1:H:C", "[::1]:H:C" or "::1:H:C".
export function isLoopbackPort(entry) {
  const e = stripQuotes(entry);
  if (e.startsWith("[::1]:")) return true;
  if (e.startsWith("127.0.0.1:")) return e.split(":").length >= 3;
  return false;
}

// Returns [{ ok, rule }] for every service that sets a non-loopback bind key.
export function checkComposeBinds(text) {
  const results = [];
  const services = parseComposeServices(text);
  for (const [name, svc] of Object.entries(services)) {
    for (const bind of svc.binds) {
      if (bind.value === "") continue;
      const loopbackBind = ["127.0.0.1", "localhost", "::1"].includes(bind.value);
      if (loopbackBind) {
        results.push({ ok: true, rule: `${name}: ${bind.key} is loopback` });
        continue;
      }
      // Container-internal wildcard bind: acceptable only if every published port is loopback.
      const publishedOk = svc.ports.every((p) => isLoopbackPort(p));
      results.push({ ok: publishedOk, rule: `${name}: ${bind.key} is container-internal and every published port must be loopback` });
    }
  }
  return results;
}

// Top-level networks declared "external: true" (shared with other compose projects, such as a reverse-proxy edge).
export function parseExternalNetworks(text) {
  const external = new Set();
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  let inNetworks = false;
  let nameIndent = null;
  let current = null;
  for (const raw of lines) {
    if (!raw.trim() || raw.trim().startsWith("#")) continue;
    const ind = indentOf(raw);
    const trimmed = raw.trim();
    if (ind === 0) {
      inNetworks = /^networks\s*:\s*$/.test(trimmed);
      nameIndent = null;
      current = null;
      continue;
    }
    if (!inNetworks) continue;
    if (nameIndent === null) nameIndent = ind;
    if (ind === nameIndent) {
      current = trimmed.replace(/\s*:.*$/, "");
      if (/:\s*\{.*external\s*:\s*true/.test(trimmed)) external.add(current);
      continue;
    }
    if (current && /^external\s*:\s*true\b/.test(trimmed)) external.add(current);
  }
  return external;
}

// Services that nothing outside this compose project can reach: no published port and no external network.
// A URL that names such a service stays on the private docker network of this deployment.
export function privateComposeServices(text) {
  const external = parseExternalNetworks(text);
  const services = parseComposeServices(text);
  return new Set(Object.entries(services)
    .filter(([, svc]) => svc.ports.length === 0 && svc.networks.every((n) => !external.has(n)))
    .map(([name]) => name));
}
