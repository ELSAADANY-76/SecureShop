# Threat model (owner: Lojain)

## Assets
- User accounts and passwords
- Store credit balances
- Orders and order history
- Coupon codes
- Admin access

## Entry points
TODO: one line per form, URL parameter and admin page.

## Attackers
- Anonymous visitor
- Logged-in normal user trying to reach other users' data or admin pages
- Attacker hosting a malicious page that a logged-in user visits (CSRF)
