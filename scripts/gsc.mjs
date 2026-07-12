#!/usr/bin/env node

import { createSign } from "node:crypto";
import { execFile } from "node:child_process";
import { chmod, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import tls from "node:tls";
import { promisify } from "node:util";

const CONFIG_DIR = join(homedir(), ".config", "gsc");
const KEY_PATH = process.env.GSC_SERVICE_ACCOUNT || join(CONFIG_DIR, "service-account.json");
const CACHE_PATH = join(CONFIG_DIR, "token-cache.json");
const SCOPE = "https://www.googleapis.com/auth/webmasters.readonly";
const TOKEN_LIFETIME_SECONDS = 3600;
const CACHE_LIFETIME_MS = 55 * 60 * 1000;
const MAX_ROW_LIMIT = 25_000;
const DIMENSIONS = new Set(["query", "page", "country", "device", "date"]);
const DEVICES = new Set(["desktop", "mobile", "tablet"]);
const execFileAsync = promisify(execFile);
let proxyAgentPromise;

function base64Url(value) {
  return Buffer.from(value).toString("base64url");
}

function parseArgs(args) {
  const options = {};
  const positional = [];

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }

    const [rawName, inlineValue] = arg.slice(2).split("=", 2);
    const name = rawName.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
    if (name === "json" || name === "help") {
      options[name] = true;
      continue;
    }

    const value = inlineValue ?? args[index + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`Missing value for --${rawName}`);
    }
    options[name] = value;
    if (inlineValue === undefined) index += 1;
  }

  return { options, positional };
}

async function readJson(path) {
  return JSON.parse(await readFile(path, "utf8"));
}

async function getAccessToken() {
  let account;
  try {
    account = await readJson(KEY_PATH);
  } catch (error) {
    if (error.code === "ENOENT") {
      throw new Error(`Service account key not found: ${KEY_PATH}`);
    }
    throw error;
  }

  if (!account.client_email || !account.private_key || !account.token_uri) {
    throw new Error(`Invalid service account key: ${KEY_PATH}`);
  }

  try {
    const cached = await readJson(CACHE_PATH);
    if (
      cached.access_token
      && cached.client_email === account.client_email
      && cached.scope === SCOPE
      && Date.now() - cached.created_at < CACHE_LIFETIME_MS
    ) {
      return cached.access_token;
    }
  } catch (error) {
    if (error.code !== "ENOENT" && !(error instanceof SyntaxError)) throw error;
  }

  const now = Math.floor(Date.now() / 1000);
  const header = base64Url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = base64Url(JSON.stringify({
    iss: account.client_email,
    scope: SCOPE,
    aud: account.token_uri,
    iat: now,
    exp: now + TOKEN_LIFETIME_SECONDS,
  }));
  const unsignedToken = `${header}.${claims}`;
  const signer = createSign("RSA-SHA256");
  signer.update(unsignedToken);
  signer.end();
  const assertion = `${unsignedToken}.${signer.sign(account.private_key, "base64url")}`;

  const result = await requestJson(account.token_uri, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }).toString(),
  });

  await mkdir(dirname(CACHE_PATH), { recursive: true });
  const temporaryPath = `${CACHE_PATH}.${process.pid}.tmp`;
  await writeFile(temporaryPath, JSON.stringify({
    access_token: result.access_token,
    client_email: account.client_email,
    scope: SCOPE,
    created_at: Date.now(),
  }), { mode: 0o600 });
  await rename(temporaryPath, CACHE_PATH);
  if (process.platform !== "win32") await chmod(CACHE_PATH, 0o600);
  return result.access_token;
}

async function apiRequest(url, init = {}) {
  const token = await getAccessToken();
  try {
    return await requestJson(url, {
    ...init,
    headers: {
      authorization: `Bearer ${token}`,
      ...(init.body ? { "content-type": "application/json" } : {}),
      ...init.headers,
    },
  });
  } catch (error) {
    if (error.statusCode === 403) {
      throw new Error(`${error.message}\nCheck that the service account email has Full permission in Search Console.`);
    }
    throw error;
  }
}

class HttpsProxyAgent extends https.Agent {
  constructor(proxyUrl) {
    super();
    this.proxy = new URL(proxyUrl);
  }

  createConnection(options, callback) {
    const proxyTransport = this.proxy.protocol === "https:" ? https : http;
    const request = proxyTransport.request({
      host: this.proxy.hostname,
      port: this.proxy.port || (this.proxy.protocol === "https:" ? 443 : 80),
      method: "CONNECT",
      path: `${options.host}:${options.port || 443}`,
      headers: {
        host: `${options.host}:${options.port || 443}`,
        ...(this.proxy.username ? {
          "proxy-authorization": `Basic ${Buffer.from(`${decodeURIComponent(this.proxy.username)}:${decodeURIComponent(this.proxy.password)}`).toString("base64")}`,
        } : {}),
      },
    });
    request.setTimeout(30_000, () => request.destroy(new Error("Proxy connection timed out")));
    request.once("connect", (response, socket, head) => {
      if (response.statusCode !== 200) {
        socket.destroy();
        return callback(new Error(`Proxy CONNECT failed with status ${response.statusCode}`));
      }
      if (head.length) socket.unshift(head);
      callback(null, tls.connect({
        socket,
        servername: options.servername || options.host,
      }));
    });
    request.once("error", callback);
    request.end();
  }
}

async function windowsProxyUrl() {
  if (process.platform !== "win32") return undefined;
  try {
    const key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    const [{ stdout: enabled }, { stdout: server }] = await Promise.all([
      execFileAsync("reg.exe", ["query", key, "/v", "ProxyEnable"]),
      execFileAsync("reg.exe", ["query", key, "/v", "ProxyServer"]),
    ]);
    if (!/0x1\s*$/m.test(enabled)) return undefined;
    const proxySetting = server.match(/ProxyServer\s+REG_SZ\s+(.+)$/m)?.[1]?.trim();
    if (!proxySetting) return undefined;
    const proxy = proxySetting.split(";").find((item) => item.startsWith("https="))?.slice(6)
      || proxySetting.split(";").find((item) => item.startsWith("http="))?.slice(5)
      || proxySetting;
    return proxy.includes("://") ? proxy : `http://${proxy}`;
  } catch {
    return undefined;
  }
}

async function getProxyAgent() {
  if (!proxyAgentPromise) {
    proxyAgentPromise = (async () => {
      const proxyUrl = process.env.HTTPS_PROXY || process.env.https_proxy || await windowsProxyUrl();
      return proxyUrl ? new HttpsProxyAgent(proxyUrl) : undefined;
    })();
  }
  return proxyAgentPromise;
}

async function requestJson(url, { method = "GET", headers = {}, body } = {}) {
  const agent = await getProxyAgent();
  return new Promise((resolve, reject) => {
    const request = https.request(url, { method, headers, agent }, (response) => {
      let text = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { text += chunk; });
      response.on("end", () => {
        let result = {};
        try {
          result = text ? JSON.parse(text) : {};
        } catch {
          return reject(new Error(`Unexpected response from ${new URL(url).hostname}`));
        }
        if (response.statusCode < 200 || response.statusCode >= 300) {
          const error = new Error(result.error_description || result.error?.message || result.error || `${response.statusCode} ${response.statusMessage}`);
          error.statusCode = response.statusCode;
          return reject(error);
        }
        resolve(result);
      });
    });
    request.setTimeout(30_000, () => request.destroy(new Error("Request timed out")));
    request.once("error", reject);
    if (body) request.write(body);
    request.end();
  });
}

async function listSites() {
  const result = await apiRequest("https://www.googleapis.com/webmasters/v3/sites");
  return result.siteEntry || [];
}

async function resolveSite(requestedSite, inspectedUrl) {
  const sites = await listSites();
  const configuredSite = requestedSite || process.env.GSC_SITE_URL;
  if (configuredSite) {
    const match = sites.find((site) => site.siteUrl === configuredSite);
    if (!match) throw new Error(`Property is not accessible: ${configuredSite}`);
    return match.siteUrl;
  }

  if (inspectedUrl) {
    const hostname = new URL(inspectedUrl).hostname;
    const matchingSites = sites.filter(({ siteUrl }) => (
      siteUrl.startsWith("sc-domain:")
        ? hostname === siteUrl.slice(10) || hostname.endsWith(`.${siteUrl.slice(10)}`)
        : inspectedUrl.startsWith(siteUrl)
    ));
    if (matchingSites.length === 1) return matchingSites[0].siteUrl;
  }

  if (sites.length === 1) return sites[0].siteUrl;
  const available = sites.map((site) => `  ${site.siteUrl}`).join("\n") || "  (none)";
  throw new Error(`Choose a property with --site or GSC_SITE_URL:\n${available}`);
}

function isoDate(date) {
  return date.toISOString().slice(0, 10);
}

function queryDates(options) {
  if ((options.from && !options.to) || (!options.from && options.to)) {
    throw new Error("Use --from and --to together");
  }
  if (options.from) return { startDate: options.from, endDate: options.to };

  const days = parseInteger(options.days ?? "7", "--days", 1);
  const end = new Date();
  end.setUTCHours(0, 0, 0, 0);
  end.setUTCDate(end.getUTCDate() - 3);
  const start = new Date(end);
  start.setUTCDate(start.getUTCDate() - days + 1);
  return { startDate: isoDate(start), endDate: isoDate(end) };
}

function parseInteger(value, name, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < minimum || number > maximum) {
    throw new Error(`${name} must be an integer between ${minimum} and ${maximum}`);
  }
  return number;
}

function queryBody(options) {
  const dimensions = (options.dim || "query").split(",").filter(Boolean);
  const invalidDimension = dimensions.find((dimension) => !DIMENSIONS.has(dimension));
  if (invalidDimension) throw new Error(`Unsupported dimension: ${invalidDimension}`);

  const filters = [];
  if (options.pageContains) filters.push({ dimension: "page", operator: "contains", expression: options.pageContains });
  if (options.queryContains) filters.push({ dimension: "query", operator: "contains", expression: options.queryContains });
  if (options.country) filters.push({ dimension: "country", operator: "equals", expression: options.country.toLowerCase() });
  if (options.device) {
    const device = options.device.toLowerCase();
    if (!DEVICES.has(device)) throw new Error(`Unsupported device: ${options.device}`);
    filters.push({ dimension: "device", operator: "equals", expression: device });
  }

  return {
    ...queryDates(options),
    dimensions,
    type: options.type || "web",
    rowLimit: parseInteger(options.limit ?? "1000", "--limit", 1, MAX_ROW_LIMIT),
    startRow: parseInteger(options.offset ?? "0", "--offset"),
    ...(filters.length ? { dimensionFilterGroups: [{ groupType: "and", filters }] } : {}),
  };
}

function formatPercent(value) {
  return `${(Number(value || 0) * 100).toFixed(2)}%`;
}

function printTable(rows) {
  if (!rows.length) {
    console.log("No data returned.");
    return;
  }
  console.table(rows);
}

async function sitesCommand(options) {
  const sites = await listSites();
  if (options.json) return console.log(JSON.stringify({ siteEntry: sites }, null, 2));
  printTable(sites.map(({ siteUrl, permissionLevel }) => ({ property: siteUrl, permission: permissionLevel })));
}

async function queryCommand(options) {
  const site = await resolveSite(options.site);
  const body = queryBody(options);
  const result = await apiRequest(
    `https://www.googleapis.com/webmasters/v3/sites/${encodeURIComponent(site)}/searchAnalytics/query`,
    { method: "POST", body: JSON.stringify(body) },
  );
  if (options.json) return console.log(JSON.stringify(result, null, 2));
  printTable((result.rows || []).map((row) => ({
    ...Object.fromEntries(body.dimensions.map((dimension, index) => [dimension, row.keys?.[index] || ""])),
    clicks: row.clicks || 0,
    impressions: row.impressions || 0,
    ctr: formatPercent(row.ctr),
    position: Number(row.position || 0).toFixed(2),
  })));
}

async function inspectCommand(url, options) {
  if (!url) throw new Error("inspect requires a URL");
  new URL(url);
  const site = await resolveSite(options.site, url);
  const result = await apiRequest("https://searchconsole.googleapis.com/v1/urlInspection/index:inspect", {
    method: "POST",
    body: JSON.stringify({ inspectionUrl: url, siteUrl: site, languageCode: "en-US" }),
  });
  if (options.json) return console.log(JSON.stringify(result, null, 2));
  const index = result.inspectionResult?.indexStatusResult || {};
  printTable([{
    url,
    verdict: index.verdict || "",
    coverage: index.coverageState || "",
    indexing: index.indexingState || "",
    crawl: index.pageFetchState || "",
    canonical: index.googleCanonical || index.userCanonical || "",
    lastCrawl: index.lastCrawlTime || "",
  }]);
}

async function sitemapsCommand(options) {
  const site = await resolveSite(options.site);
  const result = await apiRequest(`https://www.googleapis.com/webmasters/v3/sites/${encodeURIComponent(site)}/sitemaps`);
  if (options.json) return console.log(JSON.stringify(result, null, 2));
  printTable((result.sitemap || []).map((sitemap) => ({
    path: sitemap.path,
    type: sitemap.type || "",
    submitted: sitemap.lastSubmitted || "",
    processed: sitemap.lastDownloaded || "",
    pending: Boolean(sitemap.isPending),
    warnings: sitemap.warnings || 0,
    errors: sitemap.errors || 0,
  })));
}

function printHelp() {
  console.log(`Usage:
  node scripts/gsc.mjs sites [--json]
  node scripts/gsc.mjs query [options]
  node scripts/gsc.mjs inspect <url> [--site <property>] [--json]
  node scripts/gsc.mjs sitemaps [--site <property>] [--json]

Query options:
  --site <property>       GSC property; optional when only one is accessible
  --dim <list>            query,page,country,device,date (default: query)
  --days <n>              Window ending 3 days ago (default: 7)
  --from <YYYY-MM-DD>     Explicit start date; requires --to
  --to <YYYY-MM-DD>       Explicit end date; requires --from
  --limit <n>             1-${MAX_ROW_LIMIT} (default: 1000)
  --offset <n>            Starting row (default: 0)
  --page-contains <text>  Filter page URL
  --query-contains <text> Filter query text
  --country <code>        Filter country code
  --device <device>       desktop, mobile, or tablet
  --type <type>           Search type (default: web)
  --json                  Print raw JSON

Environment:
  GSC_SERVICE_ACCOUNT     Override the service account JSON path
  GSC_SITE_URL            Default GSC property`);
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  const { options, positional } = parseArgs(args);
  if (!command || command === "help" || options.help) return printHelp();

  if (command === "sites") return sitesCommand(options);
  if (command === "query") return queryCommand(options);
  if (command === "inspect") return inspectCommand(positional[0], options);
  if (command === "sitemaps") return sitemapsCommand(options);
  throw new Error(`Unknown command: ${command}`);
}

main().catch((error) => {
  console.error(`GSC error: ${error.message}`);
  process.exitCode = 1;
});
