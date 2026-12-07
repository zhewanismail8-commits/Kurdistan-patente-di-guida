
// channels-loader.js - loads 500 channels from tv_channels.json and overrides hardcoded 15
(function(){
  async function load(){
    try{
      let r = await fetch('tv_channels.json');
      if(!r.ok) return;
      let data = await r.json();
      console.log('Loaded TV channels from JSON:', data.length);
      // Try common global names used by patente app
      window.TV_CHANNELS = data;
      window.CHANNELS = data;
      window.tvChannels = data;
      try{ localStorage.setItem('tv_channels_500', JSON.stringify(data)); }catch(e){}
      // Dispatch event so app can re-render if it listens
      window.dispatchEvent(new CustomEvent('tv500-loaded', {detail: data}));
      // If app shows count element, update it
      setTimeout(()=>{
        let els = document.querySelectorAll('*');
        // Force re-render by reloading TV list if app has render function
        if(window.renderTV) window.renderTV();
        if(window.renderChannels) window.renderChannels();
      }, 500);
    }catch(e){ console.log('tv_channels.json not found', e); }
  }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', load);
  else load();
})();
