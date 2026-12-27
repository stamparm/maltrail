# Maltrail logo

| asset | file | use |
| --- | --- | --- |
| logo | [`logo.png`](logo.png), [`logo-dark.png`](logo-dark.png) | README and large surfaces: the clay M, the wordmark and the foot |
| icon | [`../html/images/mlogo.png`](../html/images/mlogo.png), [`../html/favicon.ico`](../html/favicon.ico) | dashboard header, browser tab, avatars. The M alone, never the foot |
| flat icon | [`icon-flat.svg`](icon-flat.svg) | one-colour print, and 16 px (it is the smallest size in the favicon), where the clay M loses its outline |
| social preview | [`social-preview.png`](social-preview.png) | GitHub link previews; uploaded by hand under Settings → General → Social preview |

* **Tagline** — "Malicious traffic detection system" (the GitHub description), word for word wherever a tagline
  appears: README, social preview, SECURITY.md. The dashboard header has none - an app bar is logo only.
* **Wordmark** — JetBrains Mono Bold (OFL), converted to outlines, the same in the README and the dashboard
  (`main.js` injects it inline in `currentColor`, so it follows the theme).
* **The M** is a 爪 made of golden clay, with two eyes and a pair of brows. It is the same M as in the 4.0 film. It has a
  dark outline and then a white one. The white one carries it on dark backgrounds.
* **Gold** of the flat M is `#f2b705`, its outline `#111`.
* **The foot** is the crisp print over its own 10-unit mosaic, cell opacity = ink coverage: the trail as lossy
  data, and Maltrail recovering it. The cells are inset by a 1-unit gap so they read as discrete samples; touching,
  they read as a broken alpha channel (four blind reviews said exactly that). It only works large, which is why the icon leaves it out.
