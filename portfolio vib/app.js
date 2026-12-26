const filterButtons = [...document.querySelectorAll(".filter-button")];
const projectCards = [...document.querySelectorAll(".project-card")];
const visibleCount = document.querySelector("#visible-count");
const emptyState = document.querySelector("#empty-state");
const menuToggle = document.querySelector(".menu-toggle");
const siteNav = document.querySelector("#site-nav");
const projectSearch = document.querySelector("#project-search");
const chessPreview = document.querySelector(".chess-preview");
let activeFilter = "all";

const chessSquares = Array.from({ length: 64 }, (_, squareIndex) => {
  const rank = Math.floor(squareIndex / 8);
  const file = squareIndex % 8;
  const square = document.createElement("span");

  square.classList.toggle("is-dark", (rank + file) % 2 === 1);
  if (rank === 0 || rank === 7) {
    square.classList.add(rank === 0 ? "black-piece" : "white-piece");
  } else if (rank === 1 || rank === 6) {
    square.classList.add(rank === 1 ? "black-piece" : "white-piece");
  }

  return square;
});

chessPreview.append(...chessSquares);

function updateProjects() {
  const query = projectSearch.value.trim().toLocaleLowerCase();
  let count = 0;

  projectCards.forEach((card) => {
    const matchesFilter = activeFilter === "all" || card.dataset.category.split(" ").includes(activeFilter);
    const matchesSearch = !query || card.textContent.toLocaleLowerCase().includes(query);
    const visible = matchesFilter && matchesSearch;

    card.hidden = !visible;
    if (visible) count += 1;
  });

  visibleCount.textContent = String(count).padStart(2, "0");
  emptyState.hidden = count > 0;
}

filterButtons.forEach((button) => {
  button.addEventListener("click", () => {
    activeFilter = button.dataset.filter;

    filterButtons.forEach((item) => {
      const active = item === button;
      item.classList.toggle("is-active", active);
      item.setAttribute("aria-pressed", String(active));
    });

    updateProjects();
  });
});

projectSearch.addEventListener("input", updateProjects);

menuToggle.addEventListener("click", () => {
  const isOpen = menuToggle.getAttribute("aria-expanded") === "true";
  menuToggle.setAttribute("aria-expanded", String(!isOpen));
  menuToggle.setAttribute("aria-label", isOpen ? "Open navigation" : "Close navigation");
  siteNav.classList.toggle("is-open", !isOpen);
});

document.addEventListener("keydown", (event) => {
  const typing = event.target.matches("input, textarea, select, [contenteditable='true']");

  if (event.key === "Escape") {
    menuToggle.setAttribute("aria-expanded", "false");
    menuToggle.setAttribute("aria-label", "Open navigation");
    siteNav.classList.remove("is-open");
    return;
  }

  if (typing || event.ctrlKey || event.metaKey || event.altKey) return;

  if (event.key === "/") {
    event.preventDefault();
    projectSearch.focus();
  } else if (event.key === "a" || event.key === "w" || event.key === "s") {
    const filter = { a: "all", w: "web", s: "software" }[event.key];
    filterButtons.find((button) => button.dataset.filter === filter).click();
  } else if (/^[1-8]$/.test(event.key)) {
    const card = projectCards[Number(event.key) - 1];
    if (card && !card.hidden) {
      card.querySelector(".project-visual").focus();
      card.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }
});

document.querySelectorAll(".project-visual").forEach((visual) => {
  const preview = visual.querySelector(".live-preview");
  if (preview) {
    preview.addEventListener("load", () => visual.classList.add("is-live"));
    preview.addEventListener("error", () => {
      visual.classList.remove("is-live");
      preview.remove();
    });
    if (preview.complete && preview.naturalWidth > 0) visual.classList.add("is-live");
  }

  visual.addEventListener("pointermove", (event) => {
    if (event.pointerType === "touch" || !window.matchMedia("(hover: hover)").matches) return;

    const bounds = visual.getBoundingClientRect();
    const x = (event.clientX - bounds.left) / bounds.width;
    const y = (event.clientY - bounds.top) / bounds.height;
    visual.style.setProperty("--pointer-x", `${x * 100}%`);
    visual.style.setProperty("--pointer-y", `${y * 100}%`);
    visual.style.setProperty("--tilt-x", `${(0.5 - y) * 4}deg`);
    visual.style.setProperty("--tilt-y", `${(x - 0.5) * 5}deg`);
  });

  visual.addEventListener("pointerleave", () => {
    visual.style.setProperty("--tilt-x", "0deg");
    visual.style.setProperty("--tilt-y", "0deg");
    visual.style.setProperty("--pointer-x", "50%");
    visual.style.setProperty("--pointer-y", "50%");
  });
});

siteNav.addEventListener("click", (event) => {
  if (event.target.closest("a")) {
    menuToggle.setAttribute("aria-expanded", "false");
    menuToggle.setAttribute("aria-label", "Open navigation");
    siteNav.classList.remove("is-open");
  }
});

document.querySelector("#year").textContent = String(new Date().getFullYear());