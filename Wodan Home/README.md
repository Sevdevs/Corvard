# Wodan Home

The page you land on when you open Wodan (http://127.0.0.1:8760). Since Wodan
1.1 it is served by Wodan.exe itself (the Wodan control centre, which runs in
the background while Wodan is running), not by a Docker container, so it opens
the moment you double-click Wodan.exe and shows each app coming online.

- `site/index.html`: the page. Tiles show each app's state (checked by the
  control centre every few seconds); **Activity** shows what Wodan is doing and
  any problems; **Stop Wodan** stops every app and closes Wodan.
- **Collect** (a tool, not an app): runs Wodan Collect on this PC with your
  answers, or prepares a USB drive with Wodan Collect and your answers for
  another PC.
- `site/nav.js`: the app switcher shown in every Wodan app's top bar (Alt+W;
  Alt+1 to Alt+9 jump to an app). Apps include it from
  `http://127.0.0.1:8760/nav.js`; it shows nothing when Wodan isn't running.
- `logs/wodan.log`: what the control centre did (starting, stopping, problems).
- To add an app: give its folder a `wodan-app.json` (copy one from Wodan
  Forensics). Apps come in three kinds (`kind`): Docker apps (the default),
  native Windows programs started in the background (Wodan Console), and tools
  you run yourself (Wodan Collect). Tile icons are in `ICONS` in
  `site/index.html` and `nav.js`.

Safety: the control centre listens on 127.0.0.1 only and refuses requests
addressed to any other host name. Every action needs the page's own token and
comes only from this page's origin; the app list read by the switcher is open
only to the Wodan apps' own addresses.
