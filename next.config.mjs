/** @type {import('next').NextConfig} */
const nextConfig = {
  // @screenpipe/js touches node built-ins; keep it external on the server.
  serverExternalPackages: ["@screenpipe/js"],
};

export default nextConfig;
