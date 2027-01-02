# Public API / Veřejné API

## English

Public, versioned part: everything under `/api/v1/`. The machine-readable description with request bodies, answers and
errors is `/api/openapi.json` (interactive view: `/api/docs`). Everything else under `/api/` serves the web interface
and may change with any release.

Rules for the public part:

- Adding a path, an optional request field or an answer field is allowed at any time; clients ignore unknown fields.
- A path or a documented field is not removed, renamed or given another meaning without notice. It is first listed as
  deprecated (`DEPRECATED` in `sentinel/api_spec.py`, `deprecated: true` in the spec, a line in HISTORY.md), keeps
  working for at least three months and two releases, and only then goes away.
- A change that cannot be made this way gets a new prefix (`/api/v2/`); `/api/v1/` stays during the same period.
- A security fix may close a path or a field at once; HISTORY.md says so.

## Česky

Veřejná verzovaná část: vše pod `/api/v1/`. Strojově čitelný popis s těly požadavků, odpověďmi a chybami je
`/api/openapi.json` (interaktivně `/api/docs`). Ostatní cesty pod `/api/` slouží webovému rozhraní a mohou se měnit
s každým vydáním.

Pravidla veřejné části:

- Přidat cestu, nepovinné pole požadavku nebo pole odpovědi lze kdykoli; klienti neznámá pole ignorují.
- Cestu ani popsané pole nelze bez upozornění odstranit, přejmenovat ani mu dát jiný význam. Nejdřív se označí jako
  zastaralé (`DEPRECATED` v `sentinel/api_spec.py`, `deprecated: true` v popisu, řádek v HISTORY.cs.md), funguje dál
  nejméně tři měsíce a dvě vydání a teprve pak zmizí.
- Změna, která takto udělat nejde, dostane novou předponu (`/api/v2/`); `/api/v1/` po stejnou dobu zůstává.
- Bezpečnostní oprava může cestu nebo pole uzavřít hned; HISTORY.cs.md to uvede.
