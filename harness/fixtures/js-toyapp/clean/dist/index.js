'use strict';
const { computePrice, licenseKey } = require("./app");
console.log("price: " + computePrice(825, 0.09).toFixed(2));
console.log("key: " + licenseKey("unbla-fixture-2026"));
