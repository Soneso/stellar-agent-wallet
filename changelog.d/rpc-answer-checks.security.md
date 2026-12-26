- Friendbot requests follow no redirect, so an allowed Friendbot host cannot send
  the request to another host.
- `friendbot --friendbot-url-unchecked` prints the endpoint without its username
  and password.
- A password with a comma, an apostrophe or a closing parenthesis no longer
  remains in a redacted endpoint error.
- A path credential of `.` or `..` is refused at enrollment and at use, because a
  URL path drops it and the request would carry no credential.
- The contract code lookup and the claim cross-check refuse an entry of another
  key, account or asset.
