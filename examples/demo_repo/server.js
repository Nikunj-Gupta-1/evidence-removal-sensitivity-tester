// Sample frontend/API client used by TrustGate JS reachability demo
const axios = require('axios');

async function fetchSecOpsFeed() {
  const res = await axios.get('https://osv.dev/api/v1/query');
  return res.data;
}

module.exports = { fetchSecOpsFeed };
