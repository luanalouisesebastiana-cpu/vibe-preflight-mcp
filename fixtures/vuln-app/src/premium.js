// FIXTURE VULNERÁVEL: premium decidido no navegador — basta editar o localStorage.
export function unlockPremium() {
  localStorage.setItem("premium", "true");
}

export function isPremium() {
  return localStorage.getItem("premium") === "true";
}
