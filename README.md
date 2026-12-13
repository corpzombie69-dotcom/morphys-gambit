# Morphy's Gambit

A chess game against an opponent modeled on Paul Morphy's attacking style, with saved games, a move analyzer and a rough rating estimate. Runs as a static website on GitHub Pages, with sign-in and saved games handled by Firebase.

## Files

- `index.html`: the whole game.
- `firebase-config.js`: the connection values for the Firebase project. Fill these in before sign-in works.
- `firestore.rules`: the database security rules. Paste these into Firebase (Firestore Database > Rules) and publish them.

## How saving works

- Signed in: games are stored in Firestore under `users/<the person's id>/games`, and the game in progress under `users/<id>/state/current`. The security rules let each person read and write only their own.
- Not signed in: games are stored in the browser only.
- Games played before signing in are moved to the account at the next sign-in.

## Sign-in

Email link sign-in (no passwords). In Firebase: Authentication > Sign-in method > Email/Password, with "Email link (passwordless sign-in)" turned on, and the GitHub Pages address added under Authentication > Settings > Authorized domains.

## Credits

- Chess rules, engine and analyzer written for this project.
- Fonts: IM Fell English and Cormorant Garamond, from Google Fonts.
- Firebase JavaScript SDK, loaded from Google's servers.
- App icon: drawn in code for this project. The knight shape is the ♞ character from the DejaVu Sans font (free licence, dejavu-fonts.github.io).
- Board pieces: the chess characters from the player's own system fonts (DejaVu Sans or Segoe UI Symbol), drawn as small pictures.
