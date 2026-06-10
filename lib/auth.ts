import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import type { NextAuthOptions } from "next-auth";
import CredentialsProvider from "next-auth/providers/credentials";

let JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  if (process.env.NODE_ENV === "production") {
    throw new Error(
      "JWT_SECRET environment variable is not set. Please add it to your .env file.",
    );
  } else {
    // Use a local development fallback to avoid crashing during dev
    // WARNING: this is insecure and should NOT be used in production
    // Set JWT_SECRET in your .env for proper security.
    // eslint-disable-next-line no-console
    console.warn(
      "JWT_SECRET not set — using insecure development fallback. Add JWT_SECRET to .env for production.",
    );
    JWT_SECRET = "dev-secret";
  }
}

export interface JWTPayload {
  id: string;
  email: string;
  role: "user" | "admin" | "superadmin";
  eventId?: string; // For users
  eventIds?: string[]; // For admins
}

export const hashPassword = async (password: string): Promise<string> => {
  return bcrypt.hash(password, 12);
};

export const comparePassword = async (
  password: string,
  hashedPassword: string,
): Promise<boolean> => {
  return bcrypt.compare(password, hashedPassword);
};

export const generateToken = (payload: JWTPayload): string => {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: "7d" });
};

export const verifyToken = (token: string): JWTPayload | null => {
  try {
    return jwt.verify(token, JWT_SECRET) as JWTPayload;
  } catch (error) {
    return null;
  }
};

export const generateOTP = (): string => {
  return Math.floor(100000 + Math.random() * 900000).toString();
};

// NextAuth configuration
export const authOptions: NextAuthOptions = {
  providers: [
    CredentialsProvider({
      name: "Credentials",
      credentials: {
        email: { label: "Email", type: "email" },
        password: { label: "Password", type: "password" },
      },
      async authorize(credentials) {
        // This is a placeholder - actual authentication is handled by your custom API routes
        // NextAuth is used here primarily for session management
        return null;
      },
    }),
  ],
  session: {
    strategy: "jwt",
  },
  secret: JWT_SECRET,
  pages: {
    signIn: "/login",
  },
};
