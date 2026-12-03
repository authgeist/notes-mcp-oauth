// A tiny stand-in for a browser, so scripts can go through Keycloak's real
// login pages: it keeps cookies, follows redirects and submits forms.
export class Browser {
  #cookies = new Map();

  // Follows redirects inside Keycloak. Stops at a redirect that leaves it,
  // such as the client's callback, and returns that address as `leftTo`.
  async open(url, form) {
    const origin = new URL(url).origin;
    for (let hop = 0; hop < 15; hop++) {
      const res = await fetch(url, {
        method: form ? 'POST' : 'GET',
        body: form ? new URLSearchParams(form) : undefined,
        headers: { cookie: [...this.#cookies].map(([k, v]) => `${k}=${v}`).join('; ') },
        redirect: 'manual',
      });
      for (const cookie of res.headers.getSetCookie()) {
        const [pair] = cookie.split(';');
        const at = pair.indexOf('=');
        const [name, value] = [pair.slice(0, at), pair.slice(at + 1)];
        if (value === '' || /max-age=0/i.test(cookie)) this.#cookies.delete(name);
        else this.#cookies.set(name, value);
      }
      const location = res.headers.get('location');
      if (!location) return { status: res.status, url, html: await res.text() };
      url = new URL(location, url).href;
      form = undefined;
      if (new URL(url).origin !== origin) return { status: res.status, leftTo: new URL(url) };
    }
    throw new Error('Too many redirects');
  }

  static formAction(page) {
    const action = page.html?.match(/<form[^>]*\saction="([^"]+)"/)?.[1].replaceAll('&amp;', '&');
    return action && new URL(action, page.url).href;
  }
}
