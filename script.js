const searchButton = document.querySelector(".search-button");
const searchOverlay = document.querySelector(".search-overlay");
const searchClose = document.querySelector(".search-close");
const searchInput = document.querySelector(".search-box input");
const menuButton = document.querySelector(".menu-button");
const navLinks = document.querySelector(".nav-links");

function openSearch() {
  searchOverlay.classList.add("open");
  searchOverlay.setAttribute("aria-hidden", "false");
  window.setTimeout(() => searchInput.focus(), 200);
}

function closeSearch() {
  searchOverlay.classList.remove("open");
  searchOverlay.setAttribute("aria-hidden", "true");
  searchInput.value = "";
}

searchButton.addEventListener("click", openSearch);
searchClose.addEventListener("click", closeSearch);
searchOverlay.addEventListener("click", (event) => {
  if (event.target === searchOverlay) closeSearch();
});

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeSearch();
});

menuButton.addEventListener("click", () => {
  const isOpen = navLinks.classList.toggle("open");
  menuButton.setAttribute("aria-expanded", String(isOpen));
});

navLinks.querySelectorAll("a").forEach((link) => {
  link.addEventListener("click", () => {
    navLinks.classList.remove("open");
    menuButton.setAttribute("aria-expanded", "false");
  });
});

const slides = [...document.querySelectorAll(".slide")];
let activeSlide = 0;
window.setInterval(() => {
  slides[activeSlide].classList.remove("active");
  activeSlide = (activeSlide + 1) % slides.length;
  slides[activeSlide].classList.add("active");
}, 5000);
