'use strict';
// The display is told this Sentinel by the address the administrator uses.
document.getElementById('own').value = location.origin;
// and speaks the language this person uses in the web interface
document.getElementById('ui_lang').value = localStorage.getItem('sentinel_lang') || '';
