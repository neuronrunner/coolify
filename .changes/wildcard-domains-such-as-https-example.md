---
type: added
---
Wildcard domains such as `https://*.example.com` for applications, services, and previews on servers with the Traefik proxy ([#11684](https://github.com/coollabsio/coolify/issues/11684))

- A wildcard domain matches one subdomain label, and an exact domain of another resource on the same server takes precedence. An HTTPS wildcard domain needs a certificate resolver with the DNS-01 challenge, or no certificate resolver and your own wildcard certificate
