<script lang="ts">
  // C58 (#1459): "Mark your own devices, in a terminal", a screen of its own. Opened by "How to set it up" under the three Mode 3 sentences of the old task page (C51); that page went in C60 (#1461), so nothing opens this screen now.
  import TerminalGuide from "./TerminalGuide.svelte";
  import { OWN_DEVICE_GUIDE } from "../lib/linuxGuide";
</script>

<TerminalGuide guide={OWN_DEVICE_GUIDE} testid="own-device-guide" />
