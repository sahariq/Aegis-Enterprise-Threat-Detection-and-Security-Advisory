import mongoose from "mongoose";
import dotenv from "dotenv";
import path from "path";
import { fileURLToPath } from "url";
import fs from "fs";

// Load auth backend's .env file
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Try to load .env.local first (with credentials), fallback to .env
const envLocalPath = path.join(__dirname, "../.env.local");
const envPath = path.join(__dirname, "../.env");

if (fs.existsSync(envLocalPath)) {
  console.log("📄 Loading environment from .env.local");
  dotenv.config({ path: envLocalPath });
} else {
  console.log("📄 Loading environment from .env");
  dotenv.config({ path: envPath });
}

export const connectDB = async () => {
  try {
    const mongoUri = process.env.MONGO_URI;
    if (!mongoUri || mongoUri.trim() === "") {
      throw new Error("MONGO_URI not configured");
    }
    
    await mongoose.connect(mongoUri, {
      dbName: "aegis",
      serverSelectionTimeoutMS: 5000 // 5 second timeout
    });
    console.log("✅ MongoDB connected successfully");
  } catch (error) {
    console.error("❌ MongoDB connection error:", error.message);
    console.warn("\n⚠️  FALLBACK MODE ENABLED:");
    console.warn("   MongoDB is not available. Using hardcoded admin account:");
    console.warn("   Email: admin@aegis.local");
    console.warn("   Password: admin123\n");
    // Don't exit—allow fallback auth to work
  }
};

