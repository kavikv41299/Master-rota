// Previous clients must refresh before requesting leave. No external mail provider.
module.exports = function handler(req, res) {
    res.setHeader('Cache-Control','no-store');
    res.status(req.method==='GET'?200:410).json({ready:false,message:'Refresh Master Rota to use the Outlook request form.'});
};
