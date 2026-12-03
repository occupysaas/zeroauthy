// console-nav.mjs: sidebar navigation for console E2E specs. Section groups
// start collapsed, so a link is shown by expanding its group first.
export async function openSection(page, name, options = {}) {
  const nav = page.getByRole('navigation', { name: 'Sections' });
  const link = nav.getByRole('link', { name, ...options });
  if (!(await link.isVisible())) {
    await nav.locator('li', { has: link }).locator('h2 button').first().click();
  }
  await link.click();
}
