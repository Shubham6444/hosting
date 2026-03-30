const mongoose = require("mongoose");

const NginxSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },

    container: {
      type: String,
      required: true,
      index: true,
    },

    route: {
      type: String,
      required: true,
      trim: true,
    },

    type: {
      type: String,
      enum: ["ui", "backend"],
      required: true,
    },

    port: {
      type: Number,
      required: function () {
        return this.type === "backend";
      },
    },

    dir: {
      type: String,
      required: function () {
        return this.type === "ui";
      },
    },

    isActive: {
      type: Boolean,
      default: true,
      index: true,
    },
  },
  { timestamps: true },
);

// UNIQUE: one route per container per user
NginxSchema.index({ userId: 1, container: 1, route: 1 }, { unique: true });

// Normalize route before save
NginxSchema.pre("save", function (next) {
  if (this.route && !this.route.startsWith("/")) {
    this.route = "/" + this.route;
  }
  if (this.route.length > 1 && this.route.endsWith("/")) {
    this.route = this.route.slice(0, -1);
  }
  next();
});

// ✅ FIX: async pre hook — no next() parameter needed
// This avoids "next is not a function" error in older Mongoose versions
NginxSchema.pre("findOneAndUpdate", async function () {
  const update = this.getUpdate();

  if (update && update.$set && update.$set.route) {
    let route = update.$set.route;
    if (!route.startsWith("/")) route = "/" + route;
    if (route.length > 1 && route.endsWith("/")) route = route.slice(0, -1);
    update.$set.route = route;
  }

  const filter = this.getFilter();
  if (filter && filter.route) {
    let route = filter.route;
    if (!route.startsWith("/")) route = "/" + route;
    if (route.length > 1 && route.endsWith("/")) route = route.slice(0, -1);
    filter.route = route;
  }
});

module.exports = mongoose.model("Nginx", NginxSchema);
