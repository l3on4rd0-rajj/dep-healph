const fs = require("fs");
const path = require("path");
const tls = require("tls");
const axios = require("axios");

if (
  process.platform === "win32" &&
  typeof tls.getCACertificates === "function" &&
  typeof tls.setDefaultCACertificates === "function"
) {
  try {
    tls.setDefaultCACertificates([
      ...tls.getCACertificates("default"),
      ...tls.getCACertificates("system"),
    ]);
  } catch {
    // Older Node builds may expose the API but not support the system store.
  }
}

const EOL_NAME_OVERRIDES = {
  "@prisma/client": "prisma",
  "swagger-ui-express": "swagger-ui",
  "maven:org.hibernate/hibernate-core": "hibernate-orm",
  node: "nodejs",
  nodejs: "nodejs",
  python: "python",
  openjdk: "java",
  jdk: "java",
  java: "java",
  golang: "go",
  go: "go",
  ruby: "ruby",
  php: "php",
  dotnet: "dotnet",
  "aspnet": "aspnet-core",
  "aspnetcore": "aspnet-core",
};

const EOL_PREFIX_OVERRIDES = [
  ["maven:org.springframework.boot/", "spring-boot"],
  ["maven:org.springframework/", "spring-framework"],
  ["maven:org.apache.tomcat.embed/", "tomcat"],
  ["maven:org.apache.logging.log4j/", "log4j"],
];

const PACKAGE_ECOSYSTEMS = new Set(["npm", "pypi", "nuget", "rubygems", "crates", "maven", "packagist", "go"]);
const DEFAULT_EOL_ECOSYSTEMS = new Set(["runtime", "container", "debian", "alpine"]);

const cli = parseArgs(process.argv.slice(2));
const sbomPath = cli.sbomPath ? path.resolve(cli.sbomPath) : null;
const projectDir = sbomPath && sbomPath !== "-" ? path.dirname(sbomPath) : process.cwd();
const outputJsonPath = path.resolve(cli.outputJson || path.join(process.cwd(), "eol-report.json"));
const outputMarkdownPath = path.resolve(cli.outputMarkdown || path.join(process.cwd(), "eol-report.md"));

function parseArgs(args) {
  let sbomPath = null;
  let outputJson = null;
  let outputMarkdown = null;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--sbom") {
      sbomPath = args[index + 1] || null;
      index += 1;
    } else if (arg === "--output-json") {
      outputJson = args[index + 1] || null;
      index += 1;
    } else if (arg === "--output-md" || arg === "--output-markdown") {
      outputMarkdown = args[index + 1] || null;
      index += 1;
    } else if (!arg.startsWith("--") && !sbomPath) {
      sbomPath = arg;
    }
  }

  return {
    sbomPath,
    outputJson,
    outputMarkdown,
  };
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function readJsonFromStdin() {
  return JSON.parse(fs.readFileSync(0, "utf8"));
}

function readText(filePath) {
  return fs.readFileSync(filePath, "utf8");
}

function findSbomFiles() {
  if (!cli.sbomPath) {
    return [];
  }

  if (cli.sbomPath === "-") {
    return ["-"];
  }

  return fs.existsSync(sbomPath) ? [sbomPath] : [];
}

function parsePackageUrl(purl) {
  if (!purl || !purl.startsWith("pkg:")) {
    return null;
  }

  const withoutPrefix = purl.slice(4).split("#")[0].split("?")[0];
  const slashIndex = withoutPrefix.indexOf("/");
  if (slashIndex === -1) {
    return null;
  }

  const ecosystem = decodeURIComponent(withoutPrefix.slice(0, slashIndex));
  let nameAndVersion = withoutPrefix.slice(slashIndex + 1);
  let version = null;
  const atIndex = nameAndVersion.lastIndexOf("@");

  if (atIndex > 0) {
    version = decodeURIComponent(nameAndVersion.slice(atIndex + 1));
    nameAndVersion = nameAndVersion.slice(0, atIndex);
  }

  const parts = nameAndVersion.split("/").map((part) => decodeURIComponent(part));
  const name =
    ecosystem === "npm" && parts.length > 1 && parts[0].startsWith("@")
      ? `${parts[0]}/${parts.slice(1).join("/")}`
      : parts.join("/");

  return {
    ecosystem: normalizeEcosystem(ecosystem),
    name,
    version,
  };
}

function normalizeEcosystem(ecosystem) {
  const normalized = String(ecosystem || "unknown").toLowerCase();
  const aliases = {
    gem: "rubygems",
    cargo: "crates",
    composer: "packagist",
    maven: "maven",
    nuget: "nuget",
    pypi: "pypi",
    npm: "npm",
    golang: "go",
    go: "go",
    debian: "debian",
    alpine: "alpine",
  };
  return aliases[normalized] || normalized;
}

function getProperty(component, propertyName) {
  const properties = Array.isArray(component.properties) ? component.properties : [];
  const property = properties.find((item) => item.name === propertyName);
  return property ? property.value : null;
}

function getComponentsFromCycloneDx(sbomPath) {
  const sbom = sbomPath === "-" ? readJsonFromStdin() : readJson(sbomPath);
  const components = Array.isArray(sbom.components) ? sbom.components : [];

  return components
    .map((component) => {
      const purl = parsePackageUrl(component.purl);
      const ecosystem = purl
        ? purl.ecosystem
        : normalizeEcosystem(getProperty(component, "aquasecurity:trivy:PkgType"));

      if (!ecosystem || ecosystem === "unknown" || !component.name) {
        return null;
      }

      return normalizeComponent({
        name: purl ? purl.name : component.name,
        version: purl ? purl.version || component.version : component.version || null,
        range: null,
        ecosystem,
        type: component.type || "component",
        source: sbomPath === "-" ? "stdin" : path.relative(projectDir, sbomPath) || path.basename(sbomPath),
        purl: component.purl || null,
        direct: false,
      });
    })
    .filter(Boolean);
}

function normalizeComponent(component) {
  const packageJson = readJson(filePath);
  const packageLockPath = path.join(path.dirname(filePath), "package-lock.json");
  const packageLock = fs.existsSync(packageLockPath) ? readJson(packageLockPath) : null;

  const dependencies = [
    ...Object.entries(packageJson.dependencies || {}).map(([name, range]) => ({
      name,
      range,
      type: "dependency",
    })),
    ...Object.entries(packageJson.devDependencies || {}).map(([name, range]) => ({
      name,
      range,
      type: "devDependency",
    })),
    ...Object.entries(packageJson.optionalDependencies || {}).map(([name, range]) => ({
      name,
      range,
      type: "optionalDependency",
    })),
    ...Object.entries(packageJson.peerDependencies || {}).map(([name, range]) => ({
      name,
      range,
      type: "peerDependency",
    })),
  ];

  const runtimeComponents = Object.entries(packageJson.engines || {}).map(([name, range]) =>
    normalizeComponent({
      name,
      version: extractVersionFromRange(range),
      range,
      ecosystem: "runtime",
      type: "runtime",
      source: relativeSource(filePath),
      direct: true,
    })
  );

  return [
    ...dependencies.map((dependency) =>
      normalizeComponent({
        ...dependency,
        version: getLockedNpmVersion(packageLock, dependency.name) || extractVersionFromRange(dependency.range),
        ecosystem: "npm",
        source: relativeSource(filePath),
        direct: true,
      })
    ),
    ...runtimeComponents,
  ];
}

function getLockedNpmVersion(packageLock, packageName) {
  const packages = packageLock && packageLock.packages ? packageLock.packages : {};
  const packagePath = `node_modules/${packageName}`;
  return packages[packagePath] && packages[packagePath].version
    ? packages[packagePath].version
    : null;
}

function getComponentsFromRequirements(filePath) {
  return readText(filePath)
    .split(/\r?\n/)
    .map((line) => line.replace(/\s+#.*$/, "").trim())
    .filter((line) => line && !line.startsWith("#") && !line.startsWith("-"))
    .map((line) => {
      const requirement = line.split(";")[0].trim();
      const nameMatch = requirement.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?/);
      if (!nameMatch) {
        return null;
      }

      const constraint = requirement.slice(nameMatch[0].length).trim();
      const versionMatch = constraint.match(/^(===|==|~=|!=|<=|>=|<|>)\s*([^,\s]+)/);
      const version = versionMatch ? extractVersionFromRange(versionMatch[2]) : null;

      return normalizeComponent({
        name: nameMatch[1],
        version,
        range: line,
        ecosystem: "pypi",
        type: "dependency",
        source: relativeSource(filePath),
        direct: true,
      });
    })
    .filter(Boolean);
}

function getComponentsFromGoMod(filePath) {
  const components = [];
  const text = readText(filePath);
  const goVersion = text.match(/^go\s+([0-9.]+)/m);

  if (goVersion) {
    components.push(
      normalizeComponent({
        name: "go",
        version: goVersion[1],
        range: goVersion[1],
        ecosystem: "runtime",
        type: "runtime",
        source: relativeSource(filePath),
        direct: true,
      })
    );
  }

  for (const match of text.matchAll(/^\s*([A-Za-z0-9_.~/-]+)\s+v([0-9][^\s]*)/gm)) {
    components.push(
      normalizeComponent({
        name: match[1],
        version: match[2],
        range: `v${match[2]}`,
        ecosystem: "go",
        type: "dependency",
        source: relativeSource(filePath),
        direct: true,
      })
    );
  }

  return components;
}

function getComponentsFromDockerfile(filePath) {
  return readText(filePath)
    .split(/\r?\n/)
    .map((line) => line.trim().match(/^FROM\s+([^\s@]+)(?:@[^\s]+)?/i))
    .filter(Boolean)
    .map((match) => {
      const image = match[1];
      const tagIndex = image.lastIndexOf(":");
      const imageName = tagIndex === -1 ? image : image.slice(0, tagIndex);
      const tag = tagIndex === -1 ? "latest" : image.slice(tagIndex + 1);
      const productName = imageName.split("/").pop();

      return normalizeComponent({
        name: productName,
        version: extractVersionFromRange(tag),
        range: tag,
        ecosystem: "container",
        type: "baseImage",
        source: relativeSource(filePath),
        direct: true,
      });
    });
}

function getManifestComponents() {
  const manifestFiles = findFiles(projectDir, (filePath, fileName) => {
    if (MANIFEST_NAMES.has(fileName)) {
      return true;
    }

    return /^requirements[-_.A-Za-z0-9]*\.txt$/.test(fileName);
  });

  const components = [];
  for (const filePath of manifestFiles) {
    const fileName = path.basename(filePath);
    try {
      if (fileName === "package.json") {
        components.push(...getComponentsFromPackageJson(filePath));
      } else if (/^requirements[-_.A-Za-z0-9]*\.txt$/.test(fileName)) {
        components.push(...getComponentsFromRequirements(filePath));
      } else if (fileName === "go.mod") {
        components.push(...getComponentsFromGoMod(filePath));
      } else if (fileName === "Dockerfile") {
        components.push(...getComponentsFromDockerfile(filePath));
      }
    } catch (error) {
      components.push(
        normalizeComponent({
          name: fileName,
          version: null,
          range: null,
          ecosystem: "unknown",
          type: "manifest-error",
          source: relativeSource(filePath),
          direct: true,
          note: error.message,
        })
      );
    }
  }

  return components;
}

function normalizeComponent(component) {
  return {
    name: component.name,
    version: component.version || null,
    range: component.range || null,
    ecosystem: normalizeEcosystem(component.ecosystem),
    type: component.type || "dependency",
    source: component.source || null,
    purl: component.purl || null,
    direct: Boolean(component.direct),
    note: component.note || null,
  };
}

function relativeSource(filePath) {
  return path.relative(projectDir, filePath) || path.basename(filePath);
}

function extractVersionFromRange(range) {
  const match = String(range || "").match(/(\d+(?:\.\d+){0,3})/);
  return match ? match[1] : null;
}

function getCycleCandidates(version) {
  const normalized = String(version || "").replace(/^v/i, "");
  const match = normalized.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!match) {
    return [];
  }

  const candidates = [];
  if (match[1] && match[2] && match[3]) candidates.push(`${match[1]}.${match[2]}.${match[3]}`);
  if (match[1] && match[2]) candidates.push(`${match[1]}.${match[2]}`);
  candidates.push(match[1]);
  return [...new Set(candidates)];
}

function getExplicitEolProduct(component) {
  const exactKey = `${component.ecosystem}:${component.name}`.toLowerCase();
  if (EOL_NAME_OVERRIDES[exactKey]) {
    return EOL_NAME_OVERRIDES[exactKey];
  }

  const lowerName = String(component.name || "").toLowerCase();
  if (EOL_NAME_OVERRIDES[lowerName]) {
    return EOL_NAME_OVERRIDES[lowerName];
  }

  const prefixMatch = EOL_PREFIX_OVERRIDES.find(([prefix]) => exactKey.startsWith(prefix));
  if (prefixMatch) {
    return prefixMatch[1];
  }

  return null;
}

function normalizeEolCandidate(component) {
  const explicitProduct = getExplicitEolProduct(component);
  if (explicitProduct) {
    return explicitProduct;
  }

  const lowerName = String(component.name || "").toLowerCase();
  const withoutScope = lowerName.includes("/") ? lowerName.split("/").pop() : lowerName;
  return withoutScope.replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

function hasExplicitEolMapping(component) {
  return Boolean(getExplicitEolProduct(component));
}

function shouldQueryEol(component) {
  return DEFAULT_EOL_ECOSYSTEMS.has(component.ecosystem) || hasExplicitEolMapping(component);
}

async function getRegistryMetadata(component) {
  if (component.ecosystem === "npm") {
    return getNpmMetadata(component.name, component.version);
  }

  if (component.ecosystem === "pypi") {
    return getPypiMetadata(component.name, component.version);
  }

  if (component.ecosystem === "nuget") {
    return getNugetMetadata(component.name);
  }

  if (component.ecosystem === "rubygems") {
    return getRubyGemsMetadata(component.name);
  }

  if (component.ecosystem === "crates") {
    return getCratesMetadata(component.name);
  }

  if (component.ecosystem === "maven") {
    return getMavenMetadata(component.name);
  }

  if (component.ecosystem === "packagist") {
    return getPackagistMetadata(component.name);
  }

  return {
    latest: null,
    deprecated: null,
    publishedAt: null,
    latestPublishedAt: null,
    note: "Sem consulta de registry especifica para este ecossistema.",
  };
}

async function getNpmMetadata(packageName, version) {
  const registryName = packageName.startsWith("@") ? packageName.replace("/", "%2F") : packageName;
  const response = await axios.get(`https://registry.npmjs.org/${registryName}`, { timeout: 15000 });
  const data = response.data;
  const versionInfo = version && data.versions ? data.versions[version] : null;

  return {
    latest: data["dist-tags"] ? data["dist-tags"].latest || null : null,
    deprecated: versionInfo ? versionInfo.deprecated || null : null,
    publishedAt: data.time && version ? data.time[version] || null : null,
    latestPublishedAt:
      data.time && data["dist-tags"] && data["dist-tags"].latest
        ? data.time[data["dist-tags"].latest] || null
        : null,
  };
}

async function getPypiMetadata(packageName, version) {
  const response = await axios.get(`https://pypi.org/pypi/${encodeURIComponent(packageName)}/json`, {
    timeout: 15000,
  });
  const data = response.data;
  const releases = version && data.releases ? data.releases[version] || [] : [];
  const yanked = releases.some((release) => release.yanked);

  return {
    latest: data.info ? data.info.version || null : null,
    deprecated: yanked ? "Version is yanked on PyPI." : null,
    publishedAt: releases[0] ? releases[0].upload_time_iso_8601 || releases[0].upload_time || null : null,
    latestPublishedAt: null,
  };
}

async function getNugetMetadata(packageName) {
  const id = packageName.toLowerCase();
  const response = await axios.get(`https://api.nuget.org/v3-flatcontainer/${id}/index.json`, {
    timeout: 15000,
  });
  const versions = Array.isArray(response.data.versions) ? response.data.versions : [];
  return {
    latest: versions[versions.length - 1] || null,
    deprecated: null,
    publishedAt: null,
    latestPublishedAt: null,
  };
}

async function getRubyGemsMetadata(packageName) {
  const response = await axios.get(
    `https://rubygems.org/api/v1/versions/${encodeURIComponent(packageName)}/latest.json`,
    { timeout: 15000 }
  );
  return {
    latest: response.data ? response.data.version || null : null,
    deprecated: null,
    publishedAt: null,
    latestPublishedAt: response.data ? response.data.created_at || null : null,
  };
}

async function getCratesMetadata(packageName) {
  const response = await axios.get(`https://crates.io/api/v1/crates/${encodeURIComponent(packageName)}`, {
    timeout: 15000,
    headers: { "User-Agent": "dep-health-eol-checker" },
  });
  return {
    latest: response.data && response.data.crate ? response.data.crate.max_version || null : null,
    deprecated: null,
    publishedAt: null,
    latestPublishedAt: null,
  };
}

async function getMavenMetadata(packageName) {
  const parts = packageName.split("/");
  if (parts.length < 2) {
    return {
      latest: null,
      deprecated: null,
      publishedAt: null,
      latestPublishedAt: null,
      note: "PURL Maven sem group/artifact suficiente.",
    };
  }

  const group = parts.slice(0, -1).join(".");
  const artifact = parts[parts.length - 1];
  const query = encodeURIComponent(`g:"${group}" AND a:"${artifact}"`);
  const response = await axios.get(
    `https://search.maven.org/solrsearch/select?q=${query}&rows=1&wt=json`,
    { timeout: 15000 }
  );
  const doc = response.data.response && response.data.response.docs ? response.data.response.docs[0] : null;

  return {
    latest: doc ? doc.latestVersion || null : null,
    deprecated: null,
    publishedAt: null,
    latestPublishedAt: doc && doc.timestamp ? new Date(doc.timestamp).toISOString() : null,
  };
}

async function getPackagistMetadata(packageName) {
  const response = await axios.get(`https://repo.packagist.org/p2/${packageName}.json`, {
    timeout: 15000,
  });
  const packages = response.data.packages && response.data.packages[packageName];
  const latest = Array.isArray(packages) && packages[0] ? packages[0].version_normalized || packages[0].version : null;

  return {
    latest,
    deprecated: null,
    publishedAt: null,
    latestPublishedAt: Array.isArray(packages) && packages[0] ? packages[0].time || null : null,
  };
}

function parseComparableVersion(version) {
  const match = String(version || "").replace(/^v/i, "").match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!match) {
    return null;
  }

  return [match[1], match[2] || "0", match[3] || "0"].map((part) => Number.parseInt(part, 10));
}

function compareVersions(current, latest) {
  const currentParts = parseComparableVersion(current);
  const latestParts = parseComparableVersion(latest);

  if (!currentParts || !latestParts) {
    return null;
  }

  for (let index = 0; index < currentParts.length; index += 1) {
    if (currentParts[index] > latestParts[index]) return 1;
    if (currentParts[index] < latestParts[index]) return -1;
  }

  return 0;
}

function getPackageStatus(component, registry) {
  if (!PACKAGE_ECOSYSTEMS.has(component.ecosystem)) {
    return "not-applicable";
  }

  if (registry.deprecated) {
    return "deprecated";
  }

  if (!component.version) {
    return "version-unknown";
  }

  if (!registry.latest) {
    return "latest-unknown";
  }

  const comparison = compareVersions(component.version, registry.latest);
  if (comparison === null) {
    return "version-unparseable";
  }

  if (comparison === 0) {
    return "current";
  }

  if (comparison > 0) {
    return "newer-than-registry";
  }

  const currentParts = parseComparableVersion(component.version);
  const latestParts = parseComparableVersion(registry.latest);
  if (currentParts[0] < latestParts[0]) return "outdated-major";
  if (currentParts[1] < latestParts[1]) return "outdated-minor";
  return "outdated-patch";
}

function classifyEolStatus(cycle) {
  if (!cycle.eol || cycle.eol === false) {
    return "supported";
  }

  if (cycle.eol === true) {
    return "eol";
  }

  const eolDate = Date.parse(cycle.eol);
  if (Number.isNaN(eolDate)) {
    return "eol-date-known";
  }

  return eolDate < Date.now() ? "eol" : "supported-until-eol";
}

async function getEolData(component) {
  const product = normalizeEolCandidate(component);
  const cycleCandidates = getCycleCandidates(component.version || component.range);

  if (!shouldQueryEol(component)) {
    return {
      product: null,
      cycle: null,
      status: "not-applicable",
      eol: null,
      latest: null,
      latestReleaseDate: null,
      note: "Biblioteca de registry sem EOL formal; avalie pelo status do pacote.",
    };
  }

  if (!product) {
    return {
      product: null,
      cycle: null,
      status: "not-tracked",
      eol: null,
      latest: null,
      latestReleaseDate: null,
      note: "Nome insuficiente para consultar endoflife.date.",
    };
  }

  if (cycleCandidates.length === 0) {
    return {
      product,
      cycle: null,
      status: "version-unknown",
      eol: null,
      latest: null,
      latestReleaseDate: null,
      note: "Sem versao/ciclo suficiente para avaliar EOL.",
    };
  }

  try {
    const response = await axios.get(`https://endoflife.date/api/${product}.json`, { timeout: 15000 });
    const cycles = Array.isArray(response.data) ? response.data : [];
    let cycle = null;
    for (const candidate of cycleCandidates) {
      cycle = cycles.find((item) => String(item.cycle) === candidate);
      if (cycle) break;
    }
    if (!cycle) {
      for (const candidate of cycleCandidates) {
        cycle = cycles.find((item) => String(item.latest || "").startsWith(`${candidate}.`));
        if (cycle) break;
      }
    }

    if (!cycle) {
      return {
        product,
        cycle: cycleCandidates[0],
        status: "cycle-not-found",
        eol: null,
        latest: null,
        latestReleaseDate: null,
        note: `Produto encontrado em endoflife.date, mas nao achei ciclo ${cycleCandidates.join("/")}.`,
      };
    }

    return {
      product,
      cycle: String(cycle.cycle),
      status: classifyEolStatus(cycle),
      eol: cycle.eol || null,
      latest: cycle.latest || null,
      latestReleaseDate: cycle.latestReleaseDate || cycle.releaseDate || null,
      note: null,
    };
  } catch (error) {
    if (error.response && error.response.status === 404) {
      return {
        product,
        cycle: cycleCandidates[0],
        status: "not-tracked",
        eol: null,
        latest: null,
        latestReleaseDate: null,
        note: "Nao ha pagina/API publica dessa lib/produto no endoflife.date.",
      };
    }

    return {
      product,
      cycle: cycleCandidates[0],
      status: "error",
      eol: null,
      latest: null,
      latestReleaseDate: null,
      note: error.message,
    };
  }
}

function dedupeComponents(components) {
  const byKey = new Map();

  for (const component of components) {
    const key = [
      component.ecosystem,
      component.name.toLowerCase(),
      component.version || component.range || "unknown",
    ].join(":");
    const existing = byKey.get(key);

    if (!existing) {
      byKey.set(key, component);
      continue;
    }

    byKey.set(key, {
      ...existing,
      direct: existing.direct || component.direct,
      source: [...new Set([existing.source, component.source].filter(Boolean))].join(", "),
      purl: existing.purl || component.purl,
      range: existing.range || component.range,
    });
  }

  return [...byKey.values()].sort((a, b) =>
    `${a.ecosystem}:${a.name}`.localeCompare(`${b.ecosystem}:${b.name}`)
  );
}

function buildSummary(results) {
  return results.reduce(
    (acc, item) => {
      acc.total += 1;
      acc.byEcosystem[item.ecosystem] = (acc.byEcosystem[item.ecosystem] || 0) + 1;
      acc.byPackageStatus[item.packageStatus] = (acc.byPackageStatus[item.packageStatus] || 0) + 1;
      if (item.eol.status === "eol") acc.eolReached += 1;
      if (item.eol.status === "supported" || item.eol.status === "supported-until-eol") acc.supported += 1;
      if (item.eol.status === "not-applicable") acc.notApplicable += 1;
      if (
        item.eol.status === "not-tracked" ||
        item.eol.status === "cycle-not-found" ||
        item.eol.status === "version-unknown"
      ) {
        acc.notTracked += 1;
      }
      if (item.eol.status === "error") acc.errors += 1;
      if (item.registry.deprecated) acc.deprecated += 1;
      return acc;
    },
    {
      total: 0,
      eolReached: 0,
      supported: 0,
      notApplicable: 0,
      notTracked: 0,
      errors: 0,
      deprecated: 0,
      byEcosystem: {},
      byPackageStatus: {},
    }
  );
}

function getHealthLabel(component) {
  if (component.eol && component.eol.status === "eol") {
    return "fim de vida";
  }
  if (component.packageStatus === "deprecated") {
    return "deprecated";
  }
  if (component.packageStatus === "current") {
    return "mantida";
  }
  if (component.packageStatus === "outdated-major") {
    return "desatualizada (major)";
  }
  if (component.packageStatus === "outdated-minor") {
    return "desatualizada (minor)";
  }
  if (component.packageStatus === "outdated-patch") {
    return "desatualizada (patch)";
  }
  if (component.packageStatus === "newer-than-registry") {
    return "versão customizada";
  }
  if (component.packageStatus === "latest-unknown") {
    return "registro não verificado";
  }
  if (component.packageStatus === "version-unknown") {
    return "versão desconhecida";
  }
  if (component.eol && (component.eol.status === "supported" || component.eol.status === "supported-until-eol")) {
    return "em suporte";
  }
  if (component.eol && component.eol.status === "not-applicable") {
    return "sem EOL formal";
  }
  if (component.eol && (component.eol.status === "not-tracked" || component.eol.status === "cycle-not-found")) {
    return "sem rastreio EOL";
  }
  if (component.eol && component.eol.status === "error") {
    return "erro ao buscar EOL";
  }
  return "desconhecido";
}

function toMarkdown(report) {
  const lines = [
    "# Dependency Health Report",
    "",
    `Project: ${report.project.name}`,
    `Path: ${report.project.path}`,
    `Generated at: ${report.generatedAt}`,
    "",
    "| Ecosystem | Component | Type | Version | Range | Latest | Package status | Health | Deprecated/Yanked | EOL status | EOL product | Cycle | EOL | Source | Note |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---",
  ];

  for (const item of report.components) {
    lines.push(
      [
        item.ecosystem,
        item.name,
        item.type,
        item.version || "unknown",
        item.range || "",
        item.registry.latest || item.eol.latest || "unknown",
        item.packageStatus,
        item.health || "",
        item.registry.deprecated ? "yes" : "no",
        item.eol.status,
        item.eol.product || "",
        item.eol.cycle || "",
        item.eol.eol || "",
        item.source || "",
        item.eol.note || item.registry.note || item.note || "",
      ]
        .map((value) => String(value).replace(/\|/g, "\\|"))
        .join(" | ")
        .replace(/^/, "| ")
        .replace(/$/, " |")
    );
  }

  lines.push("");
  lines.push("## Summary");
  lines.push("");
  lines.push(`- Total components: ${report.summary.total}`);
  lines.push(`- EOL reached: ${report.summary.eolReached}`);
  lines.push(`- EOL supported: ${report.summary.supported}`);
  lines.push(`- EOL not applicable to package libs: ${report.summary.notApplicable}`);
  lines.push(`- EOL not tracked/unknown cycle: ${report.summary.notTracked}`);
  lines.push(`- Lookup errors: ${report.summary.errors}`);
  lines.push(`- Deprecated/yanked in registry: ${report.summary.deprecated}`);
  lines.push(
    `- Package status: ${Object.entries(report.summary.byPackageStatus)
      .map(([status, count]) => `${status}=${count}`)
      .join(", ")}`
  );
  lines.push(
    `- Ecosystems: ${Object.entries(report.summary.byEcosystem)
      .map(([ecosystem, count]) => `${ecosystem}=${count}`)
      .join(", ")}`
  );

  return `${lines.join("\n")}\n`;
}

async function main() {
  if (!fs.existsSync(projectDir)) {
    throw new Error(`Diretorio do projeto nao encontrado: ${projectDir}`);
  }

  const sbomFiles = findSbomFiles();
  if (sbomFiles.length === 0) {
    throw new Error(`Informe o SBOM via --sbom <arquivo> ou use '-' para ler do stdin.`);
  }

  const components = dedupeComponents(sbomFiles.flatMap((sbomPath) => getComponentsFromCycloneDx(sbomPath)));

  if (components.length === 0) {
    throw new Error(
      `Nenhum componente encontrado no SBOM informado. Verifique se o arquivo CycloneDX é válido.`
    );
  }

  console.log(`Analisando ${components.length} componentes em ${projectDir}...`);
  if (sbomFiles.length > 0) {
    console.log(`SBOM CycloneDX: ${sbomFiles.map((filePath) => path.relative(projectDir, filePath)).join(", ")}`);
  }

  const results = [];
  for (const component of components) {
    const displayedVersion =
      component.version || (component.range && component.range !== component.name ? component.range : "unknown");
    process.stdout.write(
      `- [${component.ecosystem}] ${component.name}@${displayedVersion}... `
    );

    const [registry, eol] = await Promise.all([
      getRegistryMetadata(component).catch((error) => ({
        latest: null,
        deprecated: null,
        publishedAt: null,
        latestPublishedAt: null,
        note: error.response && error.response.status === 404 ? "Nao encontrado no registry." : error.message,
      })),
      getEolData(component),
    ]);
    const packageStatus = getPackageStatus(component, registry);
    const health = getHealthLabel({ packageStatus, eol });

    results.push({
      ...component,
      registry,
      eol,
      packageStatus,
      health,
    });

    console.log(PACKAGE_ECOSYSTEMS.has(component.ecosystem) ? `${packageStatus}; ${eol.status}` : eol.status);
  }

  const report = {
    generatedAt: new Date().toISOString(),
    project: {
      name: path.basename(projectDir),
      path: projectDir,
    },
    sources: {
      sbom: sbomFiles,
    },
    summary: buildSummary(results),
    components: results,
  };

  fs.writeFileSync(outputJsonPath, `${JSON.stringify(report, null, 2)}\n`);
  fs.writeFileSync(outputMarkdownPath, toMarkdown(report));

  console.log("");
  console.log(`Relatorio JSON: ${outputJsonPath}`);
  console.log(`Relatorio Markdown: ${outputMarkdownPath}`);
}

main().catch((error) => {
  console.error(`Falha ao checar EOL: ${error.message}`);
  process.exitCode = 1;
});
