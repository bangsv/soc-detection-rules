/* ThreatScope · раздел DFIR.
   Макет повторяет структуру DFIRHub: коллекции → карточки и список, отдельные
   страницы коллекций, артефактов, реестра, журналов и теории.
   Данные лежат в /static/data/dfir, грузятся по требованию. */

import { $, $$, esc, normalize, copyText } from "./utils.js";
import { initTheme, toggleTheme } from "./theme.js";

const DATA_URL = "/static/data/dfir";

const SUBSECTIONS = [
  ["collections", "Коллекции"],
  ["artifacts", "Артефакты"],
  ["registry", "Реестр"],
  ["eventlogs", "Журналы"],
  ["theory", "Теория"],
  ["triagehound", "TriageHound"],
];

const state = {
  view: "collections",
  id: "",
  query: {},
  filters: {},
  cache: {},
};

/* -------------------------------------------------------------- оформление */

function initReveal() {
  const nodes = $$(".reveal");
  if (!nodes.length) return;
  nodes.forEach((node) => node.classList.add("is-visible"));
}

function initHeader() {
  const header = $("#site-header");
  const nav = $("#nav");
  const toggle = $("#nav-toggle");
  const onScroll = () => header?.setAttribute("data-stuck", String(window.scrollY > 8));
  onScroll();
  window.addEventListener("scroll", onScroll, { passive: true });

  toggle?.addEventListener("click", () => {
    const open = nav?.dataset.open === "true";
    if (nav) nav.dataset.open = String(!open);
    toggle.setAttribute("aria-expanded", String(!open));
    toggle.setAttribute("aria-label", open ? "Открыть меню" : "Закрыть меню");
  });

  document.addEventListener("click", (event) => {
    document.querySelectorAll(".nav-more[open]").forEach((menu) => {
      if (!menu.contains(event.target)) menu.removeAttribute("open");
    });
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") document.querySelectorAll(".nav-more[open]").forEach((menu) => menu.removeAttribute("open"));
  });
  nav?.addEventListener("click", (event) => {
    if (event.target.closest("a") && window.matchMedia("(max-width: 860px)").matches) {
      nav.dataset.open = "false";
      toggle?.setAttribute("aria-expanded", "false");
    }
  });
}

/* ---------------------------------------------------------------- загрузка */

async function load(key) {
  if (state.cache[key]) return state.cache[key];
  const file = { collections: "collections.json", artifacts: "targets.json", registry: "registry.json", eventlogs: "eventlogs.json", theory: "theory.json", details: "details.json", triagehound: "triagehound.json", index: "index.json" }[key];
  const response = await fetch(`${DATA_URL}/${file}`);
  if (!response.ok) throw new Error(`Не удалось загрузить ${file}`);
  const json = await response.json();
  state.cache[key] = json;
  return json;
}

/* --------------------------------------------------------------- разметка */

function crumbs(trail) {
  const parts = trail.map(([label, hash], index) => {
    const last = index === trail.length - 1;
    if (last) return `<span aria-current="page">${esc(label)}</span>`;
    return `<a href="#${hash}">${esc(label)}</a>`;
  });
  return `<nav class="dfir-crumbs" aria-label="Хлебные крошки">${parts.join('<span aria-hidden="true">/</span>')}</nav>`;
}

function subnav(active) {
  const links = SUBSECTIONS.map(([id, label]) => {
    const current = id === active ? ' aria-current="page"' : "";
    return `<a href="#/${id}"${current}>${esc(label)}</a>`;
  });
  return `<nav class="dfir-subnav" aria-label="Разделы DFIR">${links.join("")}</nav>`;
}

function pageHead(title, lede, meta = "") {
  return `<header class="dfir-page-head">
      <h1>${esc(title)}</h1>
      ${lede ? `<p class="dfir-page-head__lede">${lede}</p>` : ""}
      ${meta ? `<p class="dfir-page-head__meta">${meta}</p>` : ""}
    </header>`;
}

const PARENT_VIEWS = {
  artifact: "/artifacts",
  collection: "/collections",
  registryItem: "/registry",
  eventlog: "/eventlogs",
  theoryItem: "/theory",
  triagehound: "/collections",
};

function backLink() {
  return `<button class="dfir-back" type="button" data-back>← Назад</button>`;
}

function detailHead(title, lede, meta) {
  return `${backLink()}${pageHead(title, lede, meta)}`;
}

function panel({ title = "", subtitle = "", body = "", footer = "" }) {
  return `<section class="dfir-panel">
      ${title ? `<div class="dfir-panel__head"><h2 class="dfir-panel__title">${esc(title)}</h2>${subtitle ? `<span class="dfir-panel__sub">${esc(subtitle)}</span>` : ""}</div>` : ""}
      ${body}
      ${footer ? `<div class="dfir-panel__foot">${footer}</div>` : ""}
    </section>`;
}

function plural(count, forms) {
  const mod10 = count % 10;
  const mod100 = count % 100;
  if (mod10 === 1 && mod100 !== 11) return forms[0];
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 10 || mod100 >= 20)) return forms[1];
  return forms[2];
}

function card({ href, title, text, stats }) {
  return `<a class="dfir-card" href="#${href}">
      <span class="dfir-card__title">${esc(title)}</span>
      ${text ? `<span class="dfir-card__text">${esc(text)}</span>` : ""}
      ${stats ? `<span class="dfir-card__stats">${stats}</span>` : ""}
    </a>`;
}

function row({ href, name, text, author, count, wide = false }) {
  return `<a class="dfir-row${wide ? " dfir-row--wide" : ""}" href="#${href}">
      <span class="dfir-row__name">${esc(name)}</span>
      <span class="dfir-row__text">${esc(text || "")}</span>
      <span class="dfir-row__author">${esc(author || "")}</span>
      <span class="dfir-row__count">${esc(count || "")}</span>
    </a>`;
}

function facts(entries) {
  const rows = entries
    .filter(([, value]) => value)
    .map(([term, value]) => `<div class="dfir-fact"><dt>${esc(term)}</dt><dd>${value}</dd></div>`)
    .join("");
  return `<dl class="dfir-detail__facts">${rows}</dl>`;
}

function searchBox(id, placeholder, value) {
  return `<label class="dfir-search">
      <span class="visually-hidden">Поиск</span>
      <input id="${id}" type="search" autocomplete="off" spellcheck="false"
             placeholder="${esc(placeholder)}" value="${esc(value || "")}">
      <kbd>/</kbd>
    </label>`;
}

function filterRow(values, active) {
  return values
    .map(
      ([value, count]) => `<button class="dfir-facet" type="button" data-filter="${esc(value)}"
        aria-pressed="${active === value}" ${count === 0 && active !== value ? "disabled" : ""}>${esc(value)}<span class="dfir-facet__count">${count}</span></button>`,
    )
    .join("");
}

/* ------------------------------------------------------------------ поиск */

function matches(item, haystackFields, query) {
  if (!query) return true;
  const hay = normalize(haystackFields.map((value) => item[value] || "").join(" "));
  return normalize(query)
    .split(/\s+/)
    .every((word) => hay.includes(word));
}

function countBy(items, field) {
  const counts = new Map();
  for (const item of items) {
    const value = item[field];
    if (!value) continue;
    counts.set(value, (counts.get(value) || 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => String(a[0]).localeCompare(String(b[0]), "ru"));
}

/* ------------------------------------------------------------------ вьюхи */

async function renderCollections() {
  const { items } = await load("collections");
  const featuredNames = ["kapetriage", "disabled-sans-triage", "disabled-basiccollection", "evidenceofexecution"];
  const featured = items.filter((item) => featuredNames.includes(item.id));
  const rest = items.filter((item) => !featuredNames.includes(item.id));

  const cards = featured
    .map((item) =>
      card({
        href: `/collections/${item.id}`,
        title: item.name_ru || item.name,
        text: item.summary,
        stats: `<span><b>${item.refs.length}</b> ${plural(item.refs.length, ["цель", "цели", "целей"])}</span>
                <span><b>${item.resolved.length}</b> ${plural(item.resolved.length, ["артефакт", "артефакта", "артефактов"])}</span>
                <span><b>${item.paths}</b> ${plural(item.paths, ["путь", "пути", "путей"])}</span>`,
      }),
    )
    .join("");

  const rows = rest
    .map((item) =>
      row({
        href: `/collections/${item.id}`,
        name: item.name_ru || item.name,
        text: item.summary,
        author: item.author,
        count: `${item.refs.length} ${plural(item.refs.length, ["цель", "цели", "целей"])}`,
      }),
    )
    .join("");

  return `${crumbs([["DFIR", "/collections"], ["Коллекции", "/collections"]])}
    ${subnav("collections")}
    ${pageHead(
      "Коллекции для триажа",
      "Составные цели KAPE: каждая собирает набор артефактов одной командой. Соберите всё нужное для первичного разбора, не выбирая цели по одной.",
      `<b>${items.length}</b> ${plural(items.length, ["коллекция", "коллекции", "коллекций"])} · <b>${items.reduce((sum, item) => sum + item.resolved.length, 0)}</b> ${plural(
        items.reduce((sum, item) => sum + item.resolved.length, 0),
        ["связь с артефактом", "связи с артефактами", "связей с артефактами"],
      )}`,
    )}
    <div class="dfir-note-box">
      <b>Составная цель</b> ссылается на другие цели. KAPE запускает их одной командой, поэтому
      коллекция — готовый набор артефактов для первичного разбора.
    </div>
    ${panel({ title: "Основные коллекции", subtitle: `${featured.length} точки входа`, body: `<div class="dfir-cards">${cards}</div>` })}
    ${panel({
      title: "Все коллекции",
      subtitle: "Составные цели",
      body: `<div class="dfir-rows">${rows}</div>`,
      footer: `<span>${items.length} коллекций</span><span>Отсортированы по числу целей</span>`,
    })}`;
}

async function renderCollection(id) {
  const { items } = await load("collections");
  const { items: artifacts } = await load("artifacts");
  const item = items.find((entry) => entry.id === id);
  if (!item) return renderNotFound("Коллекция не найдена");

  const targets = item.resolved
    .map((name) => artifacts.find((artifact) => artifact.name === name))
    .filter(Boolean)
    .sort((a, b) => (a.name_ru || a.name).localeCompare(b.name_ru || b.name, "ru"));

  const rows = targets
    .map((artifact) =>
      row({
        href: `/artifacts/${artifact.id}`,
        name: artifact.name,
        text: artifact.summary,
        author: "",
        count: artifact.categories?.[0] || "",
      }),
    )
    .join("");

  return `${crumbs([["DFIR", "/collections"], ["Коллекции", "/collections"], [item.name_ru || item.name, ""]])}
    ${subnav("collections")}
    ${detailHead(item.name_ru || item.name, esc(item.summary || ""), `<b>${item.refs.length}</b> целей · <b>${item.resolved.length}</b> артефактов · <b>${item.paths}</b> путей`)}
    <div class="dfir-detail">
      ${facts([
        ["Автор", esc(item.author || "—")],
        ["Версия", esc(item.version || "—")],
        ["Первоисточник", `<a href="${esc(item.url)}" target="_blank" rel="noreferrer">${esc(item.url.split("/").pop())} ↗</a>`],
      ])}
      <pre class="dfir-cmd"><code>KAPE.exe --tsource C: --target ${esc(item.name)} --tdest D:\\out</code></pre>
    </div>
    ${targets.length ? panel({ title: "Что собирает", subtitle: `${targets.length} ${plural(targets.length, ["артефакт", "артефакта", "артефактов"])}`, body: `<div class="dfir-rows">${rows}</div>` }) : ""}`;
}

async function renderArtifacts() {
  const { items } = await load("artifacts");
  const query = state.query.artifacts || "";
  const filter = state.filters.artifacts || "";
  const folders = countBy(items, "folder_ru");
  const filtered = items.filter((item) => {
    if (filter && item.folder_ru !== filter) return false;
    return matches(item, ["name", "name_ru", "summary", "folder_ru", "categories"], query);
  });

  const rows = filtered
    .map((item) =>
      row({
        href: `/artifacts/${item.id}`,
        name: item.name,
        text: item.summary,
        author: item.folder_ru,
        count: item.categories?.[0] || "",
      }),
    )
    .join("");

  return `${crumbs([["DFIR", "/collections"], ["Артефакты", "/artifacts"]])}
    ${subnav("artifacts")}
    ${pageHead("Артефакты Windows", "Цели KAPE: что именно собирается с хоста, по каким путям и маскам. Откройте артефакт, чтобы увидеть пути, команду запуска и коллекции, в которые он входит.", `<b>${items.length}</b> ${plural(items.length, ["артефакт", "артефакта", "артефактов"])}`)}
    <section class="dfir-panel">
      <div class="dfir-tools">
        ${searchBox("dfir-search", "Поиск: Prefetch, Amcache, Run, USB…", query)}
        <div class="dfir-filters">${filterRow(folders, filter)}</div>
        <p class="dfir-status" id="dfir-status" data-state="${query || filter ? "found" : "all"}">${
          query || filter ? `найдено ${filtered.length} из ${items.length}` : `все ${items.length}`
        }</p>
      </div>
      ${rows ? `<div class="dfir-rows">${rows}</div>` : emptyState("Ничего не найдено", "Измените запрос или снимите фильтр.")}
      <div class="dfir-panel__foot"><span>${filtered.length} ${plural(filtered.length, ["артефакт", "артефакта", "артефактов"])}</span><span>Цели KAPE</span></div>
    </section>`;
}

async function renderArtifact(id) {
  const { items } = await load("artifacts");
  const item = items.find((entry) => entry.id === id);
  if (!item) return renderNotFound("Артефакт не найден");

  const [details, collections, theory] = await Promise.all([
    load("details").catch(() => ({ items: {} })),
    load("collections").catch(() => ({ items: [] })),
    item.article ? load("theory").catch(() => ({ articles: [] })) : Promise.resolve({ articles: [] }),
  ]);

  const detail = (details.items || {})[id] || {};
  const article = item.article ? theory.articles.find((entry) => entry.id === item.article) : null;
  const included = collections.items.filter((collection) => collection.resolved.includes(item.name));

  const paragraphs = (detail.what || []).map((text) => `<p>${esc(text)}</p>`).join("");
  const shows = (detail.shows || []).map((text) => `<li>${esc(text)}</li>`).join("");
  const limits = (detail.limits || []).map((text) => `<li>${esc(text)}</li>`).join("");

  return `${crumbs([["DFIR", "/collections"], ["Артефакты", "/artifacts"], [item.name, ""]])}
    ${subnav("artifacts")}
    ${detailHead(item.name, esc(item.summary || ""), `${esc(item.folder_ru)}${item.categories?.length ? ` · ${item.categories.map(esc).join(", ")}` : ""}`)}
    <div class="dfir-detail">
      ${facts([
        ["Пути", item.paths?.length ? item.paths.map((path) => `<code>${esc(path)}</code>`).join("<br>") : ""],
        ["Маски", item.masks?.length ? item.masks.map((mask) => `<code>${esc(mask)}</code>`).join(", ") : ""],
        ["Автор", esc(item.author || "—")],
        ["Первоисточник", `<a href="${esc(item.url)}" target="_blank" rel="noreferrer">${esc(item.file || "TKAPE")} ↗</a>`],
      ])}
    </div>
    ${paragraphs ? `<section class="dfir-section"><h2>Что это</h2><div class="dfir-prose">${paragraphs}</div></section>` : ""}
    ${shows ? `<section class="dfir-section"><h2>Что показывает</h2><ul class="dfir-bullets">${shows}</ul></section>` : ""}
    ${limits ? `<section class="dfir-section"><h2>Ограничения и типичные ошибки</h2><ul class="dfir-bullets">${limits}</ul></section>` : ""}
    <section class="dfir-section"><h2>Как собрать</h2>
      <pre class="dfir-cmd"><code>${esc(item.kape)}</code></pre>
      <p class="dfir-section__note">Команда собирает цель в каталог D:\out. Для одной цели суффикс <code>--target</code> можно заменить своей целью KAPE.</p>
    </section>
    ${
      article
        ? `<section class="dfir-section">
            <h2>Подробный разбор</h2>
            <article class="dfir-article">${article.html}</article>
            <p class="dfir-links"><a href="#/theory/${esc(article.id)}">Открыть отдельной страницей →</a></p>
          </section>`
        : ""
    }
    ${
      included.length
        ? panel({
            title: "Входит в коллекции",
            subtitle: `${included.length}`,
            body: `<div class="dfir-rows">${included
              .map((collection) =>
                row({
                  href: `/collections/${collection.id}`,
                  name: collection.name_ru || collection.name,
                  text: collection.summary,
                  author: collection.author,
                  count: `${collection.resolved.length}`,
                }),
              )
              .join("")}</div>`,
          })
        : ""
    }`;
}

async function renderRegistry(id) {
  const { items } = await load("registry");
  if (id) {
    const item = items.find((entry) => entry.id === id);
    if (!item) return renderNotFound("Ключ не найден");
    return `${crumbs([["DFIR", "/collections"], ["Реестр", "/registry"], [item.name_ru || item.name, ""]])}
      ${subnav("registry")}
      ${detailHead(item.name_ru || item.name, esc(item.summary || ""), `${esc(item.section_ru)} · ${esc(item.hive)}`)}
      <div class="dfir-detail">
        ${facts([
          ["Ключ", `<code>${esc(item.path)}</code>`],
          ["Ветвь", `<code>${esc(item.hive)}</code>`],
          ["Значения", item.valueNames?.length ? item.valueNames.map((value) => `<code>${esc(value)}</code>`).join(", ") : "все значения"],
          ["Раздел", esc(item.section_ru)],
          ["Первоисточник", `<a href="${esc(item.url)}" target="_blank" rel="noreferrer">DFIRBatch.reb ↗</a>`],
        ])}
      </div>`;
  }

  const query = state.query.registry || "";
  const filter = state.filters.registry || "";
  const sections = countBy(items, "section_ru");
  const filtered = items.filter((item) => {
    if (filter && item.section_ru !== filter) return false;
    return matches(item, ["name", "name_ru", "summary", "path", "section_ru", "valueNames"], query);
  });

  const rows = filtered
    .map(
      (item) => `<tr>
        <td><a href="#/registry/${esc(item.id)}">${esc(item.name_ru || item.name)}</a></td>
        <td><code>${esc(item.path)}</code></td>
        <td>${esc(item.section_ru)}</td>
      </tr>`,
    )
    .join("");

  return `${crumbs([["DFIR", "/collections"], ["Реестр", "/registry"]])}
    ${subnav("registry")}
    ${pageHead("Реестр Windows", "Ключи из рабочего набора DFIRBatch: что искать в ветвях SYSTEM, SOFTWARE, SAM, SECURITY и NTUSER.DAT при разборе хоста.", `<b>${items.length}</b> ${plural(items.length, ["ключ", "ключа", "ключей"])}`)}
    <section class="dfir-panel">
      <div class="dfir-tools">
        ${searchBox("dfir-search", "Поиск: WinLogon, RunOnce, ShellBags…", query)}
        <div class="dfir-filters">${filterRow(sections, filter)}</div>
        <p class="dfir-status" id="dfir-status" data-state="${query || filter ? "found" : "all"}">${
          query || filter ? `найдено ${filtered.length} из ${items.length}` : `все ${items.length}`
        }</p>
      </div>
      ${filtered.length ? `<table class="dfir-table"><thead><tr><th>Ключ</th><th>Путь</th><th>Раздел</th></tr></thead><tbody>${rows}</tbody></table>` : emptyState("Ничего не найдено", "Измените запрос или снимите фильтр.")}
      <div class="dfir-panel__foot"><span>${filtered.length} ${plural(filtered.length, ["ключ", "ключа", "ключей"])}</span><span>DFIRBatch.reb</span></div>
    </section>`;
}

async function renderEventlogs(id) {
  const { items } = await load("eventlogs");
  if (id) {
    const item = items.find((entry) => entry.id === id);
    if (!item) return renderNotFound("Событие не найдено");
    return `${crumbs([["DFIR", "/collections"], ["Журналы", "/eventlogs"], [item.name_ru || String(item.eventId), ""]])}
      ${subnav("eventlogs")}
      ${detailHead(item.name_ru || `Событие ${item.eventId}`, esc(item.summary || ""), `Event ID <b>${item.eventId ?? "—"}</b> · ${esc(item.channel)}`)}
      <div class="dfir-detail">
        ${facts([
          ["Канал", `<code>${esc(item.channel)}</code>`],
          ["Event ID", `<code>${item.eventId ?? "—"}</code>`],
          ["Провайдер", item.provider ? `<code>${esc(item.provider)}</code>` : ""],
          ["Английское имя", esc(item.description || "—")],
          ["Поля", item.fields?.length ? item.fields.map((field) => `<code>${esc(field)}</code>`).join(", ") : "—"],
          ["Первоисточник", `<a href="${esc(item.url)}" target="_blank" rel="noreferrer">EvtxECmd map ↗</a>`],
        ])}
      </div>`;
  }

  const query = state.query.eventlogs || "";
  const filtered = items.filter((item) => matches(item, ["name_ru", "summary", "channel", "description", "provider", "fields", "eventId"], query));

  const rows = filtered
    .map(
      (item) => `<tr>
        <td><code>${item.eventId ?? "—"}</code></td>
        <td><a href="#/eventlogs/${esc(item.id)}">${esc(item.name_ru || item.description || "—")}</a></td>
        <td><code>${esc(item.channel)}</code></td>
      </tr>`,
    )
    .join("");

  return `${crumbs([["DFIR", "/collections"], ["Журналы", "/eventlogs"]])}
    ${subnav("eventlogs")}
    ${pageHead("Журналы событий", "События, которые разбирает EvtxECmd: канал, идентификатор и поля, извлекаемые из EVTX.", `<b>${items.length}</b> ${plural(items.length, ["событие", "события", "событий"])} · <b>${countBy(items, "channel").length}</b> каналов`)}
    <section class="dfir-panel">
      <div class="dfir-tools">
        ${searchBox("dfir-search", "Поиск: 4624, 4688, logon, firewall…", query)}
        <p class="dfir-status" id="dfir-status" data-state="${query ? "found" : "all"}">${
          query ? `найдено ${filtered.length} из ${items.length}` : `все ${items.length}`
        }</p>
      </div>
      ${filtered.length ? `<table class="dfir-table"><thead><tr><th>ID</th><th>Событие</th><th>Канал</th></tr></thead><tbody>${rows}</tbody></table>` : emptyState("Ничего не найдено", "Измените запрос.")}
      <div class="dfir-panel__foot"><span>${filtered.length} ${plural(filtered.length, ["событие", "события", "событий"])}</span><span>EvtxECmd maps</span></div>
    </section>`;
}

async function renderTriagehound() {
  const data = await load("triagehound");
  return `${crumbs([["DFIR", "/collections"], ["TriageHound", "/triagehound"]])}
    ${subnav("triagehound")}
    ${detailHead(
      data.title,
      "Локальная консоль SOC/DFIR: триаж Windows (KAPE) и Linux (UAC) превращается в граф связей между компьютерами, учётными записями, процессами, службами и артефактами.",
      `Проект автора сайта · <a href="${esc(data.url)}" target="_blank" rel="noreferrer">GitHub ↗</a>`,
    )}
    <div class="dfir-doc">
      <div class="dfir-doc__main">
        <article class="doc-shell">
          <div class="doc" id="dfir-doc">
            <div class="doc__path">
              <span class="badge badge--accent">README</span>
              <span>TriageHound/README.md</span>
            </div>
            ${data.html}
          </div>
        </article>
      </div>
      <aside class="dfir-doc__toc" aria-label="Содержание документа">
        <div class="doc-shell doc-shell--toc">
          <div class="card__head">
            <span class="card__title">Содержание</span>
            <span class="badge badge--plain" id="dfir-toc-count">0</span>
          </div>
          <nav class="doc__toc dfir-toc" id="dfir-toc" aria-label="Содержание README"></nav>
        </div>
      </aside>
    </div>`;
}

/* -------------------------------------------------- документ как в базе знаний */

function slugifyHeading(text) {
  return (
    normalize(text)
      .replace(/[^\p{L}\p{N}\s-]/gu, "")
      .trim()
      .replace(/\s+/g, "-")
      .slice(0, 60) || "section"
  );
}

let tocObserver = null;

function initTriagehoundDoc() {
  const doc = $("#dfir-doc");
  const tocSlot = $("#dfir-toc");
  if (!doc || !tocSlot) return;

  const used = new Map();
  const toc = [];
  doc.querySelectorAll("h2, h3").forEach((heading) => {
    const base = slugifyHeading(heading.textContent || "");
    const count = used.get(base) || 0;
    used.set(base, count + 1);
    const id = count ? `${base}-${count}` : base;
    heading.id = id;
    toc.push({ id, level: heading.tagName === "H2" ? 2 : 3, text: heading.textContent.trim() });
  });

  tocSlot.innerHTML = toc.length
    ? toc.map((entry) => `<a href="#/triagehound" data-toc="${esc(entry.id)}" data-level="${entry.level}">${esc(entry.text)}</a>`).join("")
    : '<p class="text-xs dim" style="padding:4px 16px 14px">В документе нет заголовков для навигации.</p>';
  const counter = $("#dfir-toc-count");
  if (counter) counter.textContent = String(toc.length);
  tocSlot.scrollTop = 0;

  doc.querySelectorAll("pre").forEach((pre) => {
    if (pre.querySelector(".doc-copy")) return;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "icon-btn doc-copy";
    button.textContent = "⧉";
    button.title = "Скопировать листинг";
    button.setAttribute("aria-label", "Скопировать листинг");
    pre.style.position = "relative";
    pre.append(button);
  });

  doc.querySelectorAll("img").forEach((image) => {
    image.loading = "lazy";
    image.decoding = "async";
    image.tabIndex = 0;
    image.setAttribute("role", "button");
    image.setAttribute("aria-label", `Увеличить изображение: ${image.alt || "скриншот из документа"}`);
  });

  tocObserver?.disconnect();
  tocObserver = null;
  if (!toc.length || !("IntersectionObserver" in window)) return;
  tocObserver = new IntersectionObserver(
    (entries) => {
      const visible = entries
        .filter((entry) => entry.isIntersecting)
        .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
      if (visible.length) setActiveToc(visible[0].target.id);
    },
    { rootMargin: "-10% 0px -70% 0px", threshold: 0 },
  );
  for (const entry of toc) {
    const heading = document.getElementById(entry.id);
    if (heading) tocObserver.observe(heading);
  }
}

function setActiveToc(id) {
  const slot = $("#dfir-toc");
  if (!slot) return;
  // Прокручиваем только саму колонку содержания. scrollIntoView на телефоне
  // тянул бы страницу к чипу наверху и сбивал прокрутку документа.
  const scrollable = slot.scrollHeight - slot.clientHeight > 4;
  slot.querySelectorAll("[data-toc]").forEach((link) => {
    const active = link.dataset.toc === id;
    link.setAttribute("aria-current", String(active));
    if (!active || !scrollable) return;
    const offset = link.getBoundingClientRect().top - slot.getBoundingClientRect().top + slot.scrollTop;
    slot.scrollTo({ top: Math.max(0, offset - slot.clientHeight / 2 + link.offsetHeight / 2), behavior: "smooth" });
  });
}

function openLightbox(image) {
  const viewer = $("#image-viewer");
  if (!viewer) return;
  const target = viewer.querySelector("img");
  target.src = image.currentSrc || image.src;
  target.alt = image.alt || "Увеличенное изображение";
  viewer.querySelector(".lightbox__caption").textContent =
    image.alt || "Нажмите вне изображения или Esc, чтобы закрыть.";
  viewer.showModal();
}

function initLightbox() {
  const viewer = $("#image-viewer");
  if (!viewer) return;
  viewer.addEventListener("click", (event) => {
    if (event.target === viewer || event.target.closest("#lightbox-close")) viewer.close();
  });
  viewer.addEventListener("close", () => {
    const image = viewer.querySelector("img");
    image.removeAttribute("src");
    image.alt = "";
    viewer.querySelector(".lightbox__caption").textContent = "";
  });
}

async function renderTheory(id) {
  const { chapters, articles } = await load("theory");
  if (id) {
    const chapter = chapters.find((entry) => entry.id === id);
    const article = articles.find((entry) => entry.id === id);
    if (!chapter && !article) return renderNotFound("Материал не найден");
    const entry = chapter || article;
    return `${crumbs([["DFIR", "/collections"], ["Теория", "/theory"], [entry.title, ""]])}
      ${subnav("theory")}
      ${detailHead(entry.title, "", chapter ? "Теоретическая глава" : `Раздел: ${esc(entry.category_ru || "")}`)}
      <article class="dfir-article">${entry.html}</article>
      <p class="dfir-links" style="margin-top: var(--space-20)">
        <a href="#/theory">← Все материалы</a>
        <a href="${esc(entry.url)}" target="_blank" rel="noreferrer">Первоисточник ↗</a>
      </p>`;
  }

  const query = state.query.theory || "";
  const chapterCards = chapters
    .filter((chapter) => matches(chapter, ["title", "summary"], query))
    .map((chapter) => card({ href: `/theory/${chapter.id}`, title: chapter.title, text: chapter.summary }))
    .join("");

  const filtered = articles.filter((article) => matches(article, ["title", "summary", "category_ru"], query));
  const byCategory = new Map();
  for (const article of filtered) {
    const key = article.category_ru || "Прочее";
    if (!byCategory.has(key)) byCategory.set(key, []);
    byCategory.get(key).push(article);
  }
  const groups = [...byCategory.entries()]
    .sort((a, b) => a[0].localeCompare(b[0], "ru"))
    .map(
      ([category, items]) => panel({
        title: category,
        subtitle: `${items.length}`,
        body: `<div class="dfir-rows">${items
          .map((article) => row({ href: `/theory/${article.id}`, name: article.title, text: stripTags(article.summary), author: "", count: "", wide: true }))
          .join("")}</div>`,
      }),
    )
    .join("");

  return `${crumbs([["DFIR", "/collections"], ["Теория", "/theory"]])}
    ${subnav("theory")}
    ${pageHead("Теория", "Как устроены артефакты Windows, с чего начать разбор и какие вопросы закрывает каждый артефакт. Главы переведены из справочника windows-forensic-artifacts.", `<b>${chapters.length}</b> ${plural(chapters.length, ["глава", "главы", "глав"])} · <b>${articles.length}</b> ${plural(articles.length, ["разбор", "разбора", "разборов"])}`)}
    <section class="dfir-panel">
      <div class="dfir-tools">
        ${searchBox("dfir-search", "Поиск по теории: Prefetch, SRUM, MFT…", query)}
        <p class="dfir-status" id="dfir-status" data-state="${query ? "found" : "all"}">${query ? `найдено ${filtered.length} из ${articles.length}` : `все ${articles.length}`}</p>
      </div>
      <div class="dfir-cards">${chapterCards || ""}</div>
    </section>
    ${groups || emptyState("Ничего не найдено", "Измените запрос.")}`;
}

/* ------------------------------------------------------------- вспомогательное */

function stripTags(html) {
  return String(html || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

function emptyState(title, text) {
  return `<div class="dfir-empty"><p class="dfir-empty__title">${esc(title)}</p><p class="dfir-empty__text">${esc(text)}</p></div>`;
}

function renderNotFound(message) {
  return `${crumbs([["DFIR", "/collections"]])}${subnav("")}${emptyState(message, "Проверьте адрес или вернитесь к списку.")}`;
}

/* --------------------------------------------------------------- маршрутизация */

const ROUTES = [
  [/^\/collections\/([^/]+)$/, "collection"],
  [/^\/collections$/, "collections"],
  [/^\/artifacts\/([^/]+)$/, "artifact"],
  [/^\/artifacts$/, "artifacts"],
  [/^\/registry\/([^/]+)$/, "registryItem"],
  [/^\/registry$/, "registry"],
  [/^\/eventlogs\/([^/]+)$/, "eventlog"],
  [/^\/eventlogs$/, "eventlogs"],
  [/^\/theory\/([^/]+)$/, "theoryItem"],
  [/^\/theory$/, "theory"],
  [/^\/triagehound$/, "triagehound"],
];

const VIEWS = {
  collections: () => renderCollections(),
  collection: (id) => renderCollection(id),
  artifacts: () => renderArtifacts(),
  artifact: (id) => renderArtifact(id),
  registry: (id) => renderRegistry(id),
  registryItem: (id) => renderRegistry(id),
  eventlogs: (id) => renderEventlogs(id),
  eventlog: (id) => renderEventlogs(id),
  theory: (id) => renderTheory(id),
  theoryItem: (id) => renderTheory(id),
  triagehound: () => renderTriagehound(),
};

function parseRoute() {
  const hash = location.hash.replace(/^#/, "") || "/collections";
  for (const [pattern, view] of ROUTES) {
    const match = hash.match(pattern);
    if (match) return { view, id: match[1] || "" };
  }
  return { view: "collections", id: "" };
}

let renderToken = 0;

async function renderRoute() {
  const { view, id } = parseRoute();
  const token = ++renderToken;
  const app = $("#dfir-app");
  if (!app) return;

  // Поиск перерисовывает страницу: сохраняем фокус и позицию курсора,
  // иначе после первого символа ввод обрывается.
  const active = document.activeElement;
  const searchFocused = active?.id === "dfir-search";
  const caret = searchFocused ? active.selectionStart : null;

  if (!app.dataset.ready) app.innerHTML = '<div class="dfir-loading">Загрузка каталога…</div>';
  try {
    const html = await VIEWS[view](id);
    if (token !== renderToken) return;
    app.innerHTML = html;
    app.dataset.ready = "1";
    window.scrollTo({ top: 0, behavior: "instant" in window ? "instant" : "auto" });
    if (view === "triagehound") initTriagehoundDoc();
    const input = $("#dfir-search");
    if (input) {
      input.value = state.query[currentKey()] || "";
      if (searchFocused) {
        input.focus({ preventScroll: true });
        const position = Math.min(caret ?? input.value.length, input.value.length);
        input.setSelectionRange(position, position);
      }
    }
  } catch (error) {
    if (token !== renderToken) return;
    app.innerHTML = `${crumbs([["DFIR", "/collections"]])}${emptyState("Раздел не загрузился", "Проверьте, что каталог данных доступен, и обновите страницу.")}`;
  }
}

function currentKey() {
  const { view } = parseRoute();
  if (view === "artifact" || view === "artifacts") return "artifacts";
  if (view === "registry" || view === "registryItem") return "registry";
  if (view === "eventlogs" || view === "eventlog") return "eventlogs";
  if (view === "theory" || view === "theoryItem") return "theory";
  if (view === "triagehound") return "triagehound";
  return "collections";
}

/* ------------------------------------------------------------------ события */

function initEvents() {
  window.addEventListener("hashchange", renderRoute);

  document.addEventListener("click", (event) => {
    const back = event.target.closest("[data-back]");
    if (back) {
      const { view } = parseRoute();
      location.hash = `#${PARENT_VIEWS[view] || "/collections"}`;
      return;
    }

    const facet = event.target.closest("[data-filter]");
    if (facet && !facet.disabled) {
      const key = currentKey();
      const value = facet.dataset.filter;
      state.filters[key] = state.filters[key] === value ? "" : value;
      renderRoute();
      return;
    }
    const link = event.target.closest('a[href^="#/"]');
    if (link && event.metaKey) window.open(link.getAttribute("href"), "_blank");

    const tocLink = event.target.closest("[data-toc]");
    if (tocLink) {
      event.preventDefault();
      const target = document.getElementById(tocLink.dataset.toc);
      if (target) {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
        setActiveToc(tocLink.dataset.toc);
      }
      return;
    }

    if (event.target.closest(".doc-copy")) {
      const pre = event.target.closest("pre");
      const text = pre?.querySelector("code")?.textContent ?? pre?.textContent ?? "";
      copyText(text.replace("⧉", "").trim(), "Листинг скопирован");
      return;
    }

    const image = event.target.closest("#dfir-doc img");
    if (image) openLightbox(image);
  });

  document.addEventListener("input", (event) => {
    if (event.target.id !== "dfir-search") return;
    const key = currentKey();
    state.query[key] = event.target.value;
    const status = $("#dfir-status");
    if (status) status.textContent = "обновление…";
    clearTimeout(state.timer);
    state.timer = setTimeout(renderRoute, 140);
  });

  document.addEventListener("keydown", (event) => {
    const typing = ["INPUT", "TEXTAREA"].includes(event.target?.tagName);
    if (!typing && !event.altKey && !event.ctrlKey && !event.metaKey) {
      if (event.key === "/") {
        event.preventDefault();
        $("#dfir-search")?.focus();
      }
      if (event.key.toLowerCase() === "t") toggleTheme();
    }
    const input = $("#dfir-search");
    if (event.key === "Escape" && document.activeElement === input) {
      input.value = "";
      state.query[currentKey()] = "";
      renderRoute();
    }
  });
}

/* ------------------------------------------------------------------ запуск */

initTheme();
initHeader();
initReveal();
initLightbox();
initEvents();
renderRoute();