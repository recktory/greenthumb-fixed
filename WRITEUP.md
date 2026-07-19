# WRITEUP.md - GreenThumb Security Fixes

## FIX 1 — SQL Injection: Login Bypass

Where: server.js, POST /login

Problem: username/password were concatenated straight into the SQL string:
```js
const sql = `SELECT id, username FROM users WHERE username = '${username}' AND password = '${password}'`;
```

Payload: username = curator' --, password left blank. The -- comments out the password check, so it logs you in as curator with no password at all.

Fix: used ? placeholders instead:
```js
const sql = `SELECT id, username FROM users WHERE username = ? AND password = ?`;
user = get(sql, [username, password]);
```
Now input is always treated as plain data, never as SQL, so the payload just gets searched for as a literal (nonexistant) username.

Limits: only stops SQLi, doesn't stop brute forcing or the fact that passwords are stored in plaintext (out of scope for this assignment)


## FIX 2 - SQL Injection: UNION Dump + sort param

Where: server.js, GET /search.

Problem: search term and sort were both concatenated into the query.

Payload: nothing' UNION SELECT id, username, password, 'x' FROM users -- 
had to match the 4 column count of the real query. this dumped every username/password onto the search results page.

Fix: bound the search term with ?: rows = all(sql, [%${q}%, %${q}%]);
About sort - can't be fixed with ? because it's a column name/keyword position, not a value, and binding only works on values. Confirmed it was still raw SQL by visiting ?sort=species vs ?sort=title DESC and watching the order change. an attacker could abuse this to ask true/false questions about the database structure without needing an error message

Fix for sort: hardcoded allow-list of valid options:
```js
const ALLOWED_SORTS = { title: 'title', species: 'species', location: 'location', newest: 'created_at DESC' };
const orderBy = ALLOWED_SORTS[sort] || 'title';
```

Limits: only covers options in the list, a new option added later without updating the list would reopen the hole.



## FIX 3 — Reflected XSS

Where: server.js, GET /search.

Problem: search term echoed into the page with no encoding.

Payload: <img src=x onerror=alert(document.domain)> — the broken image triggers onerror, which runs the JS.

Fix: added an escapeHtml() helper that swaps < > & " ' for their HTML entities, ran it on the search term before rendering. Payload now shows up as visible text instead of a real tag.

Limits: only protects this one spot, every other place that prints user input needs the same treatment

## FIX 4 — Stored XSS (comments) + DOM-based XSS (shared note)

4a — Stored XSS. server.js, GET /listing/:id. Comment body/author printed with no encoding. Payload: <img src=x onerror=alert('MARKER')> posted as a comment, worse than reflected because it's saved and hits every visitor who opens the page, no click needed, and runs inside their logged in session (could steal their cookie). Fix: ran c.body and c.author through escapeHtml() too.

4b — DOM-based XSS. public/app.js. The shared-note banner read location.hash and dumped it into .innerHTML. Since the URL fragment never reaches the server, this bug is 100% client side, none of the server fixes touch it. Payload: /listing/1#note=<img src=x onerror=alert('dom-xss')> popped an alert. Fix: switched to .textContent, which shows the payload as plain text instead of parsing it as HTML.

Limits: encoding/.textContent only cover the spots I applied them, any other output point needs the same fix individually


## FIX 5 — Cookie Flags + CSP

Where: server.js, cookie in POST /login, CSP as new middleware.

Problem: session cookie had zero protection:
```js
res.setHeader('Set-Cookie', `sid=${token}; Path=/`);
```
No CSP header either, so any injected script was free to run.

Cookie fix:
```js
res.setHeader('Set-Cookie', `sid=${token}; Path=/; HttpOnly; SameSite=Strict`);
```
HttpOnly blocks JS from reading the cookie (kills session theft via XSS). SameSite=Strict stops it riding along on cross site requests (CSRF). Skipped Secure since we're on plain HTTP localhost, it would break the cookie there, should be added under real HTTPS.

CSP fix: middleware before all routes:
```js
app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
  next();
});
```
Since all JS/CSS already lives in separate files with no inline scripts, this locks out any injected inline script/onerror= without breaking the site.

Limits: CSP and cookie flags don't fix the XSS/CSRF bugs themselves, they just limit the damage if one slips through. Defense in depth on top of FIX 1-4, not a replacement for them.