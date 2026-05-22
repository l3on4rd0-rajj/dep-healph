const fs = require("fs");
const path = require("path");
const express = require("express");
const swaggerUi = require("swagger-ui-express");
const yaml = require("yaml");
const axios = require("axios");

const app = express();
const port = process.env.PORT || 3000;
const specPath = path.join(__dirname, "openapi.yaml");
const spec = yaml.parse(fs.readFileSync(specPath, "utf8"));

app.use(express.json({ limit: "50mb" }));
app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(spec));
app.get("/", (req, res) => res.redirect("/api-docs"));

// Constantes
const EOL_NAME_OVERRIDES = {
  "@prisma/client": "prisma",
  "swagger-ui-express": "swagger-ui",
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
  aspnet: "aspnet-core",
  aspnetcore: "aspnet-core",
};

const PACKAGE_ECOSYSTEMS = new Set(["npm", "pypi", "nuget", "rubygems", "crates", "maven", "packagist", "go"]);
const DEFAULT_EOL_ECOSYSTEMS = new Set(["runtime", "container", "debian", "alpine"]);

// Funções utilitárias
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

function getProperty(component, propertyName) {
  const properties = Array.isArray(component.properties) ? component.properties : [];
  const property = properties.find((item) => item.name === propertyName);
  return property ? property.value : null;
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

function getComponentsFromCycloneDx(sbom) {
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
        source: "api",
        purl: component.purl || null,
        direct: false,
      });
    })
    .filter(Boolean);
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

function normalizeEolCandidate(component) {
  const exactKey = `${component.ecosystem}:${component.name}`.toLowerCase();
  if (EOL_NAME_OVERRIDES[exactKey]) {
    return EOL_NAME_OVERRIDES[exactKey];
  }

  const lowerName = String(component.name || "").toLowerCase();
  if (EOL_NAME_OVERRIDES[lowerName]) {
    return EOL_NAME_OVERRIDES[lowerName];
  }

  const withoutScope = lowerName.includes("/") ? lowerName.split("/").pop() : lowerName;
  return withoutScope.replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

function hasExplicitEolMapping(component) {
  const exactKey = `${component.ecosystem}:${component.name}`.toLowerCase();
  const lowerName = String(component.name || "").toLowerCase();
  return Boolean(EOL_NAME_OVERRIDES[exactKey] || EOL_NAME_OVERRIDES[lowerName]);
}

function shouldQueryEol(component) {
  return DEFAULT_EOL_ECOSYSTEMS.has(component.ecosystem) || hasExplicitEolMapping(component);
}

// Métodos de metadata de registry
async function getRegistryMetadata(component) {
  if (component.ecosystem === "npm") {
    return getNpmMetadata(component.name, component.version);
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
  try {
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
  } catch (error) {
    return {
      latest: null,
      deprecated: null,
      publishedAt: null,
      latestPublishedAt: null,
      note: error.message,
    };
  }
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
    const cycle =
      cycles.find((item) => cycleCandidates.includes(String(item.cycle))) ||
      cycles.find((item) =>
        cycleCandidates.some((candidate) => String(item.latest || "").startsWith(`${candidate}.`))
      ) ||
      null;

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

// Endpoint POST /eol-report
app.post("/eol-report", async (req, res) => {
  try {
    const { sbom } = req.body;

    if (!sbom) {
      return res.status(400).json({ error: "Requisição inválida", message: "Campo 'sbom' é obrigatório" });
    }

    const components = getComponentsFromCycloneDx(sbom);

    if (components.length === 0) {
      return res.status(400).json({ error: "Sem componentes", message: "Nenhum componente encontrado no SBOM" });
    }

    const results = [];
    for (const component of components) {
      const [registry, eol] = await Promise.all([
        getRegistryMetadata(component).catch((error) => ({
          latest: null,
          deprecated: null,
          publishedAt: null,
          latestPublishedAt: null,
          note: error.message,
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
    }

    const report = {
      generatedAt: new Date().toISOString(),
      project: {
        name: "API Request",
        path: "api",
      },
      sources: {
        sbom: ["api"],
      },
      summary: buildSummary(results),
      components: results,
    };

    res.json(report);
  } catch (error) {
    console.error("Erro ao processar EOL:", error.message);
    res.status(500).json({ error: "Erro interno do servidor", message: error.message });
  }
});

app.listen(port, () => {
  console.log(`API disponível em http://localhost:${port}`);
  console.log(`Swagger UI disponível em http://localhost:${port}/api-docs`);
});
