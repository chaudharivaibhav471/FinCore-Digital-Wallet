
import './globals.css';

export const metadata = {
  title: 'FinCore | Digital Wallet',
  description: 'FinCore wallet demo'
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
