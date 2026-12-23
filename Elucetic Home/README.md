# Elucetic Home

The page you land on when you open Elucetic (http://127.0.0.1:8760). Since Elucetic
1.1 it is served by Elucetic.exe itself (the Elucetic control centre, which runs in
the background while Elucetic is running), not by a Docker container, so it opens
the moment you double-click Elucetic.exe and shows each app coming online.

- `site/index.html`: the page. Tiles show each app's state (checked by the
  control centre every few seconds); **Activity** shows what Elucetic is doing and
  any problems; **Stop Elucetic** stops every app and closes Elucetic.
- **Collect** (a tool, not an app): runs Elucetic Collect on this PC with your
  answers, or prepares a USB drive with Elucetic Collect and your answers for
  another PC.
- `site/nav.js`: the app switcher shown in every Elucetic app's top bar (Alt+W;
  Alt+1 to Alt+9 jump to an app). Apps include it from
  `http://127.0.0.1:8760/nav.js`; it shows nothing when Elucetic isn't running.
- `logs/elucetic.log`: what the control centre did (starting, stopping, problems).
- To add an app: give its folder an `elucetic-app.json` (copy one from Elucetic
  Forensics). Apps come in three kinds (`kind`): Docker apps (the default),
  native Windows programs started in the background (Elucetic Console), and tools
  you run yourself (Elucetic Collect). Tile icons are in `ICONS` in
  `site/index.html` and `nav.js`.

Safety: the control centre listens on 127.0.0.1 only and refuses requests
addressed to any other host name. Every action needs the page's own token and
comes only from this page's origin; the app list read by the switcher is open
only to the Elucetic apps' own addresses.
