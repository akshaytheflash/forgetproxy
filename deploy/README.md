# ForgetProxy — static deployment

The web demo is a pure static build (`apps/web/dist`). There is no server, no
API key and no backend: the model runs in the visitor's browser, so all this
needs is a directory of files served over **HTTPS**.

HTTPS is mandatory, not cosmetic. `navigator.gpu` (WebGPU) is only exposed in a
secure context, so over plain `http://` the demo can only run the mock fallback.

## Build

```bash
npm install
npm run build:web        # -> apps/web/dist
```

## Option A — GitHub Pages (automatic)

`.github/workflows/pages.yml` builds `apps/web/dist`, copies `index.html` to
`404.html` for the SPA fallback, and publishes the result on **every push to
`main`**. Nothing to run by hand: merge, wait about a minute, refresh
`https://<owner>.github.io/<repo>/`.

Pages is served from GitHub Actions artifacts (`Settings → Pages → Source:
GitHub Actions`), not from a branch. The `gh-pages` branch is a leftover from
the old manual publishes and is no longer read.

If Actions is unavailable and you need to publish now, the old manual route
still works against that branch:

```bash
npm run build:web
tmp=$(mktemp -d)
cp -r apps/web/dist/. "$tmp/"
cp apps/web/dist/index.html "$tmp/404.html"
touch "$tmp/.nojekyll"
git -C "$tmp" init -q && git -C "$tmp" add -A
git -C "$tmp" -c user.name=deploy -c user.email=deploy@local commit -qm "deploy"
git -C "$tmp" push -f "$PWD" HEAD:gh-pages
```

That only takes effect if Pages is switched back to "Deploy from a branch",
so treat it strictly as a break-glass option.

Result: `https://<owner>.github.io/<repo>/`.

## Option B — nginx on a VPS

Oracle Cloud images ship with a security list that often only opens ports 22 and
80. Open **443** in the OCI console (Security List / NSG ingress) or TLS cannot
be served. Then, on the box:

```bash
sudo mkdir -p /var/www/forgetproxy
sudo rsync -a --delete apps/web/dist/ /var/www/forgetproxy/
sudo chmod -R a+rX /var/www/forgetproxy

sudo install -m 644 deploy/forgetproxy.nginx.conf /etc/nginx/sites-available/forgetproxy
sudo ln -sf /etc/nginx/sites-available/forgetproxy /etc/nginx/sites-enabled/forgetproxy
sudo nginx -t && sudo systemctl reload nginx

# certificate (replace the hostname with yours)
sudo apt-get install -y certbot python3-certbot-nginx
sudo certbot --nginx -d your-host.example.com
```

`deploy/forgetproxy.nginx.conf` expects:

- the site at `/var/www/forgetproxy`
- an `ssl_certificate` pair, initially self-signed:

```bash
sudo mkdir -p /etc/nginx/ssl
sudo openssl req -x509 -nodes -newkey rsa:2048 -days 30 \
  -subj '/CN=your-host.example.com' \
  -keyout /etc/nginx/ssl/forgetproxy.key \
  -out  /etc/nginx/ssl/forgetproxy.crt
```

### Option B2 — no inbound port? Use a Cloudflare tunnel

If 443 cannot be opened, terminate TLS at Cloudflare and dial out instead. The
app is then served on a `127.0.0.1` catch-all vhost so the tunnel's random Host
header does not collide with other sites on the box:

```bash
sudo install -m 644 deploy/forgetproxy-tunnel.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now forgetproxy-tunnel
sudo journalctl -u forgetproxy-tunnel -n 40 | grep trycloudflare   # the URL
```

Note: account-less (quick) tunnels get a **new random hostname on every
restart**. Use a named tunnel with your own domain for anything long-lived.

## Deploy from this machine

`deploy/publish.sh` does build → rsync → reload for Option B:

```bash
VPS=ubuntu@203.0.113.10 SSH_KEY=~/.ssh/id_ed25519 ./deploy/publish.sh
```
