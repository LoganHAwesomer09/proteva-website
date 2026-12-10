(() => {
  const fixtureURL = 'https://example.org/#proteva-warning-test';
  let dialog;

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
    const description = element('p', 'Proteva would ask you to pause before opening a risky site. This is a safe example page. Your caregiver will not receive a notification.');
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
    document.body.append(warning);
    warning.showModal();
    dialog = warning;
  }

  function syncWarning() {
    if (location.href === fixtureURL) {
      if (!dialog) showWarning();
      return;
    }
    dialog?.remove();
    dialog = undefined;
  }

  window.addEventListener('hashchange', syncWarning);
  window.addEventListener('pageshow', syncWarning);
  syncWarning();
})();
