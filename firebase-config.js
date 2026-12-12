// Morphy's Gambit: connection to your Firebase project.
//
// Replace each PASTE_... value with the matching value from your Firebase project:
// Firebase console > Project settings (gear icon) > General > Your apps > the web app > "SDK setup and configuration" > Config.
//
// These values are not passwords. Every Firebase web app shows them to its visitors.
// What keeps each person's games private is the security rules in firestore.rules.
//
// Until these are filled in, the game still works, but games are saved only in the browser.

window.FIREBASE_CONFIG = {
  apiKey: "PASTE_API_KEY",
  authDomain: "PASTE_AUTH_DOMAIN",
  projectId: "PASTE_PROJECT_ID",
  storageBucket: "PASTE_STORAGE_BUCKET",
  messagingSenderId: "PASTE_MESSAGING_SENDER_ID",
  appId: "PASTE_APP_ID"
};
