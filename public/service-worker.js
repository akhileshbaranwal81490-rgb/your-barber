
importScripts("https://www.gstatic.com/firebasejs/10.13.2/firebase-app-compat.js");
importScripts("https://www.gstatic.com/firebasejs/10.13.2/firebase-messaging-compat.js");

const CACHE_NAME = "your-barber-v2";

const APP_FILES = [
  "/",
  "/index.html",
  "/manifest.json"
];

// FIREBASE INITIALIZATION
firebase.initializeApp({
  apiKey: "AIzaSyAbyPj0adWo-YSe6MqBLh3bJ6m6gW7VB_I",
  authDomain: "your-barber-302e6.firebaseapp.com",
  projectId: "your-barber-302e6",
  storageBucket: "your-barber-302e6.firebasestorage.app",
  messagingSenderId: "556968225738",
  appId: "1:556968225738:web:05253875302ddda5ea3d33",
  measurementId: "G-YT0J9Y7WZP"
});

const messaging = firebase.messaging();

// BACKGROUND NOTIFICATIONS
messaging.onBackgroundMessage(function(payload) {

  const title =
    payload.data?.title ||
    payload.notification?.title ||
    "YOUR BARBER";

  const options = {
    body:
      payload.data?.body ||
      payload.notification?.body ||
      "You have a new appointment update!",
    icon: "/icons/icon.svg",
    badge: "/icons/icon.svg",
    data: payload.data || {}
  };

  return self.registration.showNotification(title, options);
});

// INSTALL
self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll(APP_FILES))
  );
  self.skipWaiting();
});

// ACTIVATE
self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(
        keys
          .filter(key => key !== CACHE_NAME)
          .map(key => caches.delete(key))
      )
    )
  );
  self.clients.claim();
});

// FETCH
self.addEventListener("fetch", event => {
  const request = event.request;
  const url = new URL(request.url);

  if (
    request.method !== "GET" ||
    url.origin !== self.location.origin ||
    url.pathname.startsWith("/api/")
  ) {
    return;
  }

  event.respondWith(
    fetch(request).catch(() => caches.match(request))
  );
});

// NOTIFICATION CLICK
self.addEventListener("notificationclick", event => {

  event.notification.close();

  const target =
    event.notification.data?.target === "customer"
      ? "/customer.html"
      : "/barber.html";

  event.waitUntil(clients.openWindow(target));
});
