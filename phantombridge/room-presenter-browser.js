'use strict';

async function main() {
  const config = await fetch('config').then(res => res.json());
  const {host, room, displayName} = config;
  const script = document.createElement('script');
  script.src = 'https://' + host + '/libs/lib-jitsi-meet.min.js';
  await new Promise((resolve, reject) => {
    script.onload = resolve;
    script.onerror = reject;
    document.head.append(script);
  });
  const canvas = document.querySelector('canvas');
  const context = canvas.getContext('2d');
  function draw(image, sourceWidth, sourceHeight, frameScale = 1) {
    const frameWidth = canvas.width * frameScale;
    const frameHeight = canvas.height * frameScale;
    const scale = Math.min(frameWidth / sourceWidth, frameHeight / sourceHeight);
    const width = sourceWidth * scale;
    const height = sourceHeight * scale;
    context.fillStyle = '#141414';
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(image, (frameWidth - width) / 2, (frameHeight - height) / 2, width, height);
  }
  const media = config.web ? await prepareWeb(canvas, draw) : config.video
    ? await prepareVideo(canvas, draw, config)
    : await prepareSlides(canvas, draw, config);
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
      try {
        const tracks = JitsiMeetJS.createLocalTracksFromMediaStreams(media.streams);
        for (const track of tracks) await conference.addTrack(track);
        await media.start();
        console.info('PHANTOM_PRESENTATION_PUBLISHED');
      } catch (error) {
        console.error('Unable to publish presentation', error);
      }
    });
    conference.join();
  });
  connection.connect({});
}

async function prepareWeb(canvas, draw) {
  async function update() {
    const response = await fetch('frame');
    if (!response.ok) return false;
    const frame = await createImageBitmap(await response.blob());
    try { draw(frame, frame.width, frame.height); }
    finally { frame.close(); }
    return true;
  }
  let ready = false;
  for (let tries = 0; tries < 12 && !ready; tries++) {
    ready = await update();
    if (!ready) await new Promise(resolve => setTimeout(resolve, 500));
  }
  if (!ready) throw new Error('Unable to render web page');
  return {
    streams: [{stream: canvas.captureStream(10), mediaType: 'video', videoType: 'desktop'}],
    start() {
      async function refresh() {
        const valid = await update().catch(() => false);
        if (!valid) canvas.getContext('2d').clearRect(0, 0, canvas.width, canvas.height);
        setTimeout(refresh, 500);
      }
      void refresh();
    },
  };
}

async function prepareSlides(canvas, draw, {slides, slideMs}) {
  const images = await Promise.all(Array.from({length: slides}, async (_, index) => {
    const image = new Image();
    image.src = String(index);
    await image.decode();
    return image;
  }));
  const drawImage = image => draw(image, image.width, image.height);
  drawImage(images[0]);
  return {
    streams: [{stream: canvas.captureStream(10), mediaType: 'video', videoType: 'desktop'}],
    start() {
      const started = performance.now();
      setInterval(() => {
        const index = Math.min(images.length - 1, Math.floor((performance.now() - started) / slideMs));
        drawImage(images[index]);
      }, 100);
    },
  };
}

async function prepareVideo(canvas, draw, {maxVideoSeconds, videoFrameScale}) {
  const response = await fetch('clip');
  if (!response.ok) throw new Error('Unable to load video');
  const video = document.createElement('video');
  video.src = URL.createObjectURL(await response.blob());
  video.preload = 'auto';
  await new Promise((resolve, reject) => {
    video.onloadeddata = resolve;
    video.onerror = () => reject(new Error('Unsupported video codec'));
  });
  if (!Number.isFinite(video.duration) || video.duration <= 0 || video.duration > maxVideoSeconds ||
      !video.videoWidth || !video.videoHeight) throw new Error('Invalid video duration or dimensions');
  const audio = new AudioContext();
  const output = audio.createMediaStreamDestination();
  audio.createMediaElementSource(video).connect(output);
  const drawFrame = () => draw(video, video.videoWidth, video.videoHeight, videoFrameScale);
  drawFrame();
  return {
    streams: [
      {stream: canvas.captureStream(25), mediaType: 'video', videoType: 'desktop'},
      {stream: output.stream, mediaType: 'audio'},
    ],
    async start() {
      const redraw = setInterval(drawFrame, 40);
      video.addEventListener('ended', () => {
        clearInterval(redraw);
        console.info('PHANTOM_VIDEO_ENDED');
      }, {once: true});
      await audio.resume();
      await video.play();
    },
  };
}

main().catch(error => console.error('Unable to prepare presentation', error));
