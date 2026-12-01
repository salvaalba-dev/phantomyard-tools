'use strict';

async function main() {
  const {host, room, displayName, slides, slideMs} = await fetch('config').then(res => res.json());
  const script = document.createElement('script');
  script.src = 'https://' + host + '/libs/lib-jitsi-meet.min.js';
  await new Promise((resolve, reject) => {
    script.onload = resolve;
    script.onerror = reject;
    document.head.append(script);
  });
  const images = await Promise.all(Array.from({length: slides}, async (_, index) => {
    const image = new Image();
    image.src = String(index);
    await image.decode();
    return image;
  }));
  const canvas = document.querySelector('canvas');
  const context = canvas.getContext('2d');
  let started;
  function draw() {
    const elapsed = started === undefined ? 0 : performance.now() - started;
    const index = Math.min(images.length - 1, Math.floor(elapsed / slideMs));
    const image = images[index];
    const scale = Math.min(canvas.width / image.width, canvas.height / image.height);
    const width = image.width * scale;
    const height = image.height * scale;
    context.fillStyle = '#141414';
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(image, (canvas.width - width) / 2, (canvas.height - height) / 2, width, height);
  }
  draw();
  const stream = canvas.captureStream(10);
  JitsiMeetJS.init({disableAudioLevels: true});
  const connection = new JitsiMeetJS.JitsiConnection(null, null, {
    hosts: {domain: host, muc: 'conference.' + host},
    serviceUrl: 'wss://' + host + '/xmpp-websocket?room=' + room,
    clientNode: 'http://jitsi.org/jitsimeet',
  });
  const ce = JitsiMeetJS.events.connection;
  const je = JitsiMeetJS.events.conference;
  connection.addEventListener(ce.CONNECTION_ESTABLISHED, () => {
    const conference = connection.initJitsiConference(room, {
      openBridgeChannel: 'websocket', p2p: {enabled: false},
    });
    conference.setDisplayName(displayName);
    conference.on(je.CONFERENCE_JOINED, async () => {
      const [track] = JitsiMeetJS.createLocalTracksFromMediaStreams([
        {stream, mediaType: 'video', videoType: 'desktop'},
      ]);
      await conference.addTrack(track);
      started = performance.now();
      setInterval(draw, 100);
      console.info('PHANTOM_PRESENTATION_PUBLISHED');
    });
    conference.join();
  });
  connection.connect({});
}

main().catch(error => console.error('Unable to prepare presentation', error));
