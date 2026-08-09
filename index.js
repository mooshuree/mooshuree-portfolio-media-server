const express = require("express");
const cors = require("cors");

const path = require("path");

const app = express();

app.use(cors());
app.use("/videos", express.static("/root/mooshuree-portfolio/videos"));

app.listen(5000, () => {
    console.log("Media server running on port 5000");
});