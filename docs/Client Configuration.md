# Client Configuration

Note the endpoint at which you are running minimal-fxa-server, such as `https://fxa.yourdomain.example.com`.

Also note your sync server endpoint, such as `https://sync.yourdomain.example.com`

## Firefox Desktop

1. Navigate to `about:config`
2. Set these Firefox preferences:
    - `identity.fxaccounts.autoconfig.uri` = `https://fxa.yourdomain.example.com/`
    - If your FXA server is not HTTPS, you must set `identity.fxaccounts.allowHttp` = `true`
3. Restart Firefox
4. Proceed through the builtin account signin flow and enable sync.

## Firefox Android

1. Go to Settings → About Firefox and tap the logo 5 times.
2. Go back to Settings and open the newly appeared Sync Debug (all the way at the top).
3. Set the Custom Accounts Server to `https://fxa.yourdomain.example.com`.
4. Set the Custom Sync Server to `https://sync.yourdomain.example.com`.
5. Omit Custom Push Server (Mozilla Push Service is used).
6. Restart the app and sign in (press Use email instead).
