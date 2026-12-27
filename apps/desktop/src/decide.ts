// The decision box's page (`decide` window, C47 part B). It loads nothing
// of the main window's: only the box and the app's styles.
import { mount } from "svelte";
import DecideBox from "./components/DecideBox.svelte";
import "./app.css";

export default mount(DecideBox, { target: document.getElementById("app")! });
