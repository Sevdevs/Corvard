# Corvard Home

The page you land on when you open Corvard (http://127.0.0.1:8760). Since Corvard
1.1 it is served by Corvard.exe itself (the Corvard control centre, which runs in
the background while Corvard is running), not by a Docker container, so it opens
the moment you double-click Corvard.exe and shows each app coming online.

- `site/index.html`: the page. Tiles show each app's state (checked by the
  control centre every few seconds); **Activity** shows what Corvard is doing and
  any problems; **Stop Corvard** stops every app and closes Corvard.
- **Collect** (a tool, not an app): runs Corvard Collect on this PC with your
  answers, or prepares a USB drive with Corvard Collect and your answers for
  another PC.
- `site/nav.js`: the app switcher shown in every Corvard app's top bar (Alt+W;
  Alt+1 to Alt+9 jump to an app). Apps include it from
  `http://127.0.0.1:8760/nav.js`; it shows nothing when Corvard isn't running.
- `logs/corvard.log`: what the control centre did (starting, stopping, problems).
- To add an app: give its folder a `corvard-app.json` (copy one from Corvard
  Forensics). Apps come in three kinds (`kind`): Docker apps (the default),
  native Windows programs started in the background (Corvard Console), and tools
  you run yourself (Corvard Collect). Tile icons are in `ICONS` in
  `site/index.html` and `nav.js`.

Safety: the control centre listens on 127.0.0.1 only and refuses requests
addressed to any other host name. Every action needs the page's own token and
comes only from this page's origin; the app list read by the switcher is open
only to the Corvard apps' own addresses.
