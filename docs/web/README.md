# Tracec browser workspace

Open `docs/index.html` using a local static HTTP server:

```sh
python3 -m http.server 8000 --directory docs
```

Browse to http://localhost:8000. No package install or build step is needed. For GitHub Pages, configure the main branch and /docs publishing source in repository settings; publishing is not performed by this commit.

Run the browser engine regression assertions with Node 20+:

```sh
node docs/web/engine.test.js
```

## Boundaries

The browser uses a limited adaptation of the supplied JavaScript linter, not the full Python compiler. Synthetic demo fixtures replace real-looking supplier addresses. The browser never submits inputs; no third-party assets, analytics, cookies or persistent input storage are used. The JSON report includes codes, severity and segment numbers, not raw input or messages. Hosting providers may log normal page requests. CSP restricts network connections and form submission; review hosting headers separately.

Dollar figures are user-entered scenario assumptions, not verified retailer fees. The original Stripe simulation is replaced with an explicit local price estimator. No Stripe credentials, checkout session or backend integration exists. The evidence packet dialog is a format preview only. Rule coverage, PTI checksum parity, and standards conformance require separate independent validation. The checks do not determine whether a shipment is safe to dispatch or compliant.

The browser workspace supports dark/light modes, reduced-motion preferences, keyboard inspection, upload and drop, audit segment navigation, severity/search filters and report export. 
