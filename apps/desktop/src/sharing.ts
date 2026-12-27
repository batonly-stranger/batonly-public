// The `sharing` window's page (C47 part C): the one window that may widen what friends get. It never shows a
// friend's text and does not listen to the app's events.
import { mount } from "svelte";
import SharingWindow from "./components/SharingWindow.svelte";
import "./app.css";

export default mount(SharingWindow, { target: document.getElementById("app")! });
