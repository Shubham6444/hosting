const express = require("express");
const router = express.Router();

const domainLinkRouter = require("./domainSll/domainLink");
const vpsCreateRouter = require("./vpsCreate/createVps");
const vpsStatusRouter = require("./vpsStatus/vpsInfo");
const authRouter = require("./auth/register");
const passkeyRouter = require("./auth/passkeyAuth");
const network = require("./network/network");
const mongo = require("./mongodb/mongoRoute");
const dbms = require("./mongodb/dbms");
const mysqpl = require("./mySql/mysql");
const nginxConfig = require("../routes/nginxConf/nginx");
//admin---------------
const users = require("../routes/admin/alluser");
//---------------------
router.use("/api", domainLinkRouter);
router.use("/api", vpsCreateRouter);
router.use("/api", vpsStatusRouter); // ok ok
router.use("/api", authRouter);
router.use("/api", passkeyRouter);
router.use("/api", network);
router.use("/api", mongo);
router.use("/api", dbms);
router.use("/api", mysqpl);
router.use("/api", nginxConfig);
//admin
router.use("/api", users);
module.exports = router;
