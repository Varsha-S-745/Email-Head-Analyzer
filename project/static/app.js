(function(){
  const ta = document.getElementById('headers');
  if(!ta) return;
  const KEY='eha:headers';
  try {
    ta.value = localStorage.getItem(KEY) || ta.value;
    ta.addEventListener('input', ()=>localStorage.setItem(KEY, ta.value));
  } catch(e){}
})();