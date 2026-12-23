package main

import _ "embed"

//go:embed page.html
var pageHTML string

// nav.js is a copy of Elucetic Home's app switcher, served by Vault itself so
// the vault page never runs a script from another port.
//
//go:embed nav.js
var navJS string
