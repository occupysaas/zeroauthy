// Operator bundle for the ACUL lane: a minimal login screen built with
// Auth0's ACUL SDK (@auth0/auth0-acul-js 1.11.0), as an operator would ship it.
import Login from '@auth0/auth0-acul-js/login';

const screen = new Login();
const root = document.getElementById('root');
const form = document.createElement('form');
form.id = 'acul-form';
const title = document.createElement('h1');
title.id = 'acul-screen';
title.textContent = `ACUL ${screen.screen.name}`;
const user = Object.assign(document.createElement('input'), { id: 'acul-username', name: 'username', autocomplete: 'username' });
const pass = Object.assign(document.createElement('input'), { id: 'acul-password', name: 'password', type: 'password', autocomplete: 'current-password' });
const submit = Object.assign(document.createElement('button'), { id: 'acul-submit', type: 'submit', textContent: 'Continue' });
const errors = Object.assign(document.createElement('p'), { id: 'acul-errors' });
errors.textContent = (screen.transaction.errors ?? []).map((e) => e.code).join(',');
form.append(title, user, pass, submit, errors);
form.addEventListener('submit', (event) => {
  event.preventDefault();
  screen.login({ username: user.value, password: pass.value });
});
root.append(form);
