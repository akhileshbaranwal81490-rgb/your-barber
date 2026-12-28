
importScripts("https://www.gstatic.com/firebasejs/10.13.2/firebase-app-compat.js");
importScripts("https://www.gstatic.com/firebasejs/10.13.2/firebase-messaging-compat.js");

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

messaging.onBackgroundMessage(function(payload) {

  const notificationTitle =
    payload.notification?.title || "YOUR BARBER";

  const notificationOptions = {
    body: payload.notification?.body || "New Appointment Received!",
    icon: "/icons/icon.svg",
    badge: "/icons/icon.svg",
    data: payload.data || {}
  };

  self.registration.showNotification(
    notificationTitle,
    notificationOptions
  );

});

self.addEventListener("notificationclick", function(event) {

  event.notification.close();

  event.waitUntil(
    clients.openWindow("/barber.html")
  );

});
