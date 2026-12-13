Banb Haiti

Open Banb_Haiti.html in Opera. It connects to the configured Supabase project
and requires an internet connection.

Open Banb_Demo.html for an offline demo with sample data only.

The Supabase schema is included as schema.sql. Product images are compressed
in the browser and saved in the products table; the product-images bucket is
not required by this app version.

If validating an order or sending/viewing a message photo fails, run
order-messaging-repair.sql in Supabase Dashboard > SQL Editor, then reload
the app. This repairs the order-status RPC and private message-photo bucket
policies; it does not change existing orders or messages.

To enable GPS map buttons and limit location sharing, run
gps-location-sharing.sql in Supabase Dashboard > SQL Editor, then reload
the app. Clients, vendors and couriers can see locations only for active
orders they participate in; administrators can see all saved locations.
Each person must allow GPS and save/share their position for it to appear.

For Cloudflare Pages, add CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID
under GitHub repository Settings > Secrets and variables > Actions.
The token needs Cloudflare Pages edit access. Pushing to main then deploys
the app at https://banb-haiti-app.pages.dev.

Never put a Supabase secret/service-role key in the browser app.
