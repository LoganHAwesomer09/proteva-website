const { fixtureURL } = globalThis.protevaWarningConfig;
const { tabs } = globalThis.browser;
const form = document.querySelector('#send-warning');
const token = document.querySelector('#token');
const status = document.querySelector('#delivery-status');
const button = form.querySelector('button');

form.addEventListener('submit', async event => {
  event.preventDefault();
  button.disabled = true;
  status.textContent = 'Sending…';
  try {
    const [tab] = await tabs.query({ active: true, currentWindow: true });
    if (tab?.id === undefined || tab.url !== fixtureURL) {
      status.textContent = 'Open the private fixture in Safari before sending.';
      return;
    }
    const result = await tabs.sendMessage(tab.id, {
      action: 'send-proteva-test-warning',
      token: token.value.trim()
    });
    status.textContent = result.message;
    if (result.sent) token.value = '';
  } catch {
    status.textContent = 'Allow this extension on the private fixture and reload the page.';
  } finally {
    button.disabled = false;
  }
});
