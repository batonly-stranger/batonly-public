<script lang="ts">
  // C44 (#1445) opens this from the Linux line on "My agent" the way TermsSharing is opened (inline); C58 (#1459) is the guide.
  import TerminalGuide from "./TerminalGuide.svelte";
  import { LINUX_GUIDE } from "../lib/linuxGuide";
</script>

<TerminalGuide guide={LINUX_GUIDE} testid="linux-share-guide" />
