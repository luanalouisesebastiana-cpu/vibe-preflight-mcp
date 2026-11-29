// FIXTURE VULNERÁVEL: HTML cru com dado do usuário (XSS armazenado).
export function renderBio(user) {
  document.getElementById("bio").innerHTML = user.bio;
}
