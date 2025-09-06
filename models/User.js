const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String }, // Will be null if Google login
  googleId: { type: String }, // For Google login users
  photo: { type: String }
});

module.exports = mongoose.model("User", userSchema);
