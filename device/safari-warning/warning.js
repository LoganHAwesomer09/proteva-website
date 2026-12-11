(() => {
  const { fixtureURL, deliver } = globalThis.protevaWarningConfig;
  let dialog;
  let currentWarning;

  async function sendWarning(token) {
    if (location.href !== fixtureURL || !dialog?.open) {
      return { message: 'Open the private fixture and leave its warning visible.' };
    }
    if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) return { message: 'Paste the device token from Proteva.' };
    const state = currentWarning;
    if (state.delivery) return state.delivery;

    state.eventId ??= crypto.randomUUID();
    const request = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
      credentials: 'same-origin',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      body: JSON.stringify({ eventId: state.eventId, type: 'risky_site_warning' })
    };
    state.delivery = (async () => {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 15000);
      try {
        const response = await fetch(new URL('/api/device-event', fixtureURL), { ...request, signal: controller.signal });
        if ((response.status === 201 || response.status === 200) && (await response.json()).recorded === true) {
          return { sent: true, message: 'Test warning recorded. Refresh the caregiver dashboard.' };
        }
        if (response.status === 401) return { message: 'Sign in to the private preview in Safari and check the device token.' };
      } catch {
        // Preserve the event ID so a retry of this warning is safe after a lost response.
      } finally {
        clearTimeout(timeout);
      }
      return { message: 'Delivery could not be confirmed. Leave this warning open and try again.' };
    })();
    try {
      return await state.delivery;
    } finally {
      state.delivery = undefined;
    }
  }

  function element(tag, text) {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    return node;
  }

  function showWarning() {
    const warning = element('dialog');
    warning.id = 'proteva-test-warning';
    warning.setAttribute('aria-labelledby', 'proteva-test-title');
    warning.setAttribute('aria-describedby', 'proteva-test-description');

    const title = element('h2', 'Test warning');
    title.id = 'proteva-test-title';
    const description = element('p', deliver
      ? 'This is a safe test page. To record this warning, open Proteva Warning Test from Safari’s extensions menu and send it.'
      : 'Proteva would ask you to pause before opening a risky site. This is a safe example page. Your caregiver will not receive a notification.');
    description.id = 'proteva-test-description';

    const close = element('button', 'Dismiss');
    close.type = 'button';
    close.autofocus = true;
    close.addEventListener('click', () => warning.close());

    const preview = element('button', 'Show test event');
    preview.type = 'button';
    preview.setAttribute('aria-expanded', 'false');
    preview.setAttribute('aria-controls', 'proteva-test-event');

    const event = element('section');
    event.id = 'proteva-test-event';
    event.hidden = true;
    const payload = element('textarea');
    payload.readOnly = true;
    payload.rows = 5;
    payload.setAttribute('aria-label', 'Sample warning event JSON');
    event.append(element('p', 'This sample stays on this page.'), payload);

    preview.addEventListener('click', click => {
      if (!click.isTrusted || !warning.open || location.href !== fixtureURL) return;
      if (!payload.value) {
        payload.value = JSON.stringify({
          eventId: crypto.randomUUID(),
          type: 'risky_site_warning'
        }, null, 2);
      }
      event.hidden = !event.hidden;
      preview.setAttribute('aria-expanded', String(!event.hidden));
    });

    warning.append(title, description, close, preview, event);
    if (deliver) preview.hidden = true;
    document.body.append(warning);
    warning.showModal();
    dialog = warning;
    currentWarning = {};
  }

  function syncWarning() {
    if (location.href === fixtureURL) {
      if (!dialog) showWarning();
      return;
    }
    dialog?.remove();
    dialog = undefined;
    currentWarning = undefined;
  }

  window.addEventListener('hashchange', syncWarning);
  window.addEventListener('pageshow', syncWarning);
  if (deliver) globalThis.browser.runtime.onMessage.addListener(message => {
    if (message?.action === 'send-proteva-test-warning') return sendWarning(message.token);
  });
  syncWarning();
})();
